"""Telegram handlers: parse input, call the service, render the result.

No business rules here. Message text (subscription numbers, OTPs) is never
logged; OTP messages are deleted from the chat after reading.
"""

from __future__ import annotations

import logging
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

from telegram import Update
from telegram.error import BadRequest, Conflict
from telegram.ext import ApplicationHandlerStop, ContextTypes

from hamoon.bot import admin_panel
from hamoon.bot import keyboards as kb
from hamoon.bot import texts as t
from hamoon.services.registration import Outcome, RegistrationService, Result
from hamoon.services.states import Status

log = logging.getLogger("hamoon.bot")

# Updates are no longer dropped after an outage. A subscription number or OTP that
# reaches the bot late is not acted upon (no late submit-key / SMS, no stale OTP that
# could push a request into review): the user is asked to send it again.
STALE_INPUT = timedelta(minutes=5)
KEYNO_HELP_IMAGE = Path(__file__).parent / "assets" / "keyno_help.jpg"


def _is_stale(message) -> bool:
    sent = getattr(message, "date", None)
    return isinstance(sent, datetime) and datetime.now(UTC) - sent > STALE_INPUT


def _svc(context: ContextTypes.DEFAULT_TYPE) -> RegistrationService:
    return context.application.bot_data["service"]


async def _deny(update: Update, context, reason: str, text: str) -> None:
    await context.application.bot_data["audit_denied"](reason)
    if update.effective_chat and update.effective_chat.type == "private" and update.effective_message:
        await update.effective_message.reply_text(text)
    raise ApplicationHandlerStop


async def gate(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    """Group -1: only allow-listed Telegram ids and active admins reach any handler;
    users blocked by an admin are refused."""
    user = update.effective_user
    allowed: frozenset[int] = context.application.bot_data["allowed_ids"]
    if user is None:
        await _deny(update, context, "not_allowlisted", t.NOT_ALLOWED)
    admins = context.application.bot_data.get("admins")
    is_admin = admins is not None and await admins.active_admin_for_telegram(user.id) is not None
    if user.id not in allowed and not is_admin:
        log.warning("update from non-allowlisted user rejected")
        await _deny(update, context, "not_allowlisted", t.NOT_ALLOWED)
    context.chat_data["cid"] = uuid.uuid4()
    user_id, created = await _svc(context).touch_user(user)
    if not is_admin and await _svc(context).is_blocked(user_id):
        log.warning("update from a blocked user rejected")
        await _deny(update, context, "user_blocked", t.BLOCKED)
    context.chat_data["user_id"] = user_id
    context.chat_data["is_admin"] = is_admin  # menu cosmetics only; adm: handlers re-check
    # A user row created by this very update means this is the first contact ever.
    context.chat_data["first_contact"] = created


def _menu(context):
    return kb.main_menu(bool(context.chat_data.get("is_admin")))


def _ids(context) -> tuple[int, uuid.UUID]:
    return context.chat_data["user_id"], context.chat_data["cid"]


async def start(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    user_id, cid = _ids(context)
    admin_panel.clear_pending(context)
    first_time = bool(context.chat_data.pop("first_contact", False))
    await _svc(context).record_start(user_id, first_time=first_time, cid=cid)
    await update.effective_message.reply_text(
        t.WELCOME_NEW if first_time else t.WELCOME_BACK, reply_markup=_menu(context)
    )
    session, _active, _held = await _svc(context).current(user_id)
    hint = t.RESUME.get(session.state)
    if hint:  # an unfinished flow stays in the database; tell the user how to continue/cancel
        markup = kb.keyno_prompt() if session.state == "awaiting_keyno" else kb.cancel_only()
        await update.effective_message.reply_text(hint, reply_markup=markup)


async def cancel_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    """/cancel == the cancel button (local cancel only; never cancels anything in Karvar)."""
    user_id, cid = _ids(context)
    admin_panel.clear_pending(context)
    out = await _svc(context).withdraw(user_id, cid)
    if out.result is Result.OK and out.status is None:
        await _reply(update, t.CANCELLED_LOCAL, kb.back_to_menu())
    elif out.result is Result.WRONG_STATE and out.status is None:
        await _reply(update, t.WELCOME_BACK, _menu(context))  # nothing to cancel
    else:
        await _reply(update, *_render(out))


async def on_unsupported(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    """Photos, stickers, files, voice, unknown commands: never touch the registration flow."""
    await update.effective_message.reply_text(t.UNSUPPORTED, reply_markup=_menu(context))


async def help_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    await _reply(update, t.HELP, kb.back_to_menu())


async def _reply(update: Update, text: str, markup=None) -> None:
    if update.callback_query:
        try:
            await update.callback_query.answer()
        except BadRequest:  # e.g. "query is too old" for a button pressed during an outage
            log.info("callback query could not be answered (too old)")
        await update.callback_query.message.reply_text(text, reply_markup=markup)
    else:
        await update.effective_message.reply_text(text, reply_markup=markup)


def _render(outcome: Outcome) -> tuple[str, object | None]:
    r = outcome.result
    if r is Result.INVALID_INPUT:
        return (t.INVALID_OTP if (outcome.detail or "").startswith("otp") else t.INVALID_KEYNO), None
    simple = {
        Result.ALREADY_OWNED: t.ALREADY_OWNED,
        Result.OWNED_BY_OTHER: t.OWNED_BY_OTHER,
        Result.KEYNO_LOCKED: t.KEYNO_LOCKED,
        Result.CONSENT_UNAVAILABLE: t.CONSENT_UNAVAILABLE,
        Result.BUSY: t.BUSY,
        Result.WRONG_STATE: t.WRONG_STATE,
        Result.CONSENT_REQUIRED: t.WRONG_STATE,
    }
    if r is Result.STAGE_DISABLED:
        return t.STAGE_DISABLED, kb.cancel_only()
    if r is Result.ALREADY_IN_PROGRESS:
        return t.ALREADY_IN_PROGRESS, kb.cancel_or_menu()
    if r in simple:
        return simple[r], kb.back_to_menu()
    status = outcome.status
    if status is Status.SUBMISSION_UNKNOWN and outcome.hold_reason == "submit_4xx_unclassified":
        return t.SUBMIT_REJECTED, kb.back_to_menu()
    if status is Status.VERIFICATION_UNKNOWN and outcome.hold_reason == "verify_4xx_unclassified":
        return t.VERIFY_REJECTED, kb.back_to_menu()
    if status is Status.AWAITING_ACCESS_CONFIRMATION:
        return t.ACCESS_QUESTION, kb.access_question(outcome.request_public_id)
    if status is Status.AWAITING_OTP:
        if outcome.detail == "not_sent":
            return t.OTP_NOT_SENT, kb.cancel_only()
        if outcome.remaining_attempts is not None:
            return t.OTP_REJECTED.format(remaining=outcome.remaining_attempts), kb.cancel_only()
        return t.ASK_OTP, kb.cancel_only()
    by_status = {
        Status.VERIFIED: t.VERIFIED,
        Status.FAILED: t.FAILED_NOT_SENT,
        Status.SUBMISSION_UNKNOWN: t.SUBMISSION_UNKNOWN,
        Status.VERIFICATION_UNKNOWN: t.VERIFICATION_UNKNOWN,
        Status.NEEDS_REVIEW: t.NEEDS_REVIEW,
        Status.WITHDRAWN: t.WITHDRAWN,
        Status.CANCELLED: t.CANCELLED_LOCAL,
    }
    return by_status.get(status, t.CANCELLED_LOCAL), kb.back_to_menu()


async def on_callback(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    data = update.callback_query.data or ""
    user_id, cid = _ids(context)
    admin_panel.clear_pending(context)  # a user-flow button ends any pending admin input
    svc = _svc(context)
    if data == kb.MENU:
        await _reply(update, t.WELCOME_BACK, _menu(context))
    elif data == kb.HELP:
        await help_cmd(update, context)
    elif data == kb.REGISTER:
        out = await svc.begin_registration(user_id)
        if out.result is Result.OK:
            await _reply(update, t.ASK_KEYNO, kb.keyno_prompt())
        else:
            await _reply(update, *_render(out))
    elif data == kb.KEYNO_HELP:
        await _send_keyno_help(update, context)
    elif data.startswith(kb.LEGACY_CONSENT):  # button of the removed consent step in an old chat
        await _reply(update, t.WELCOME_BACK, _menu(context))
    elif data.startswith(kb.ACCESS_YES):
        out = await svc.confirm_access(user_id, _uuid(data[len(kb.ACCESS_YES):]), cid)
        await _reply(update, *_render(out))
    elif data.startswith(kb.ACCESS_NO):
        await _reply(update, t.ACCESS_NO, kb.cancel_only())
    elif data == kb.CANCEL:
        out = await svc.withdraw(user_id, cid)
        if out.result is Result.OK and out.status is None:
            await _reply(update, t.CANCELLED_LOCAL, kb.back_to_menu())
        else:
            await _reply(update, *_render(out))
    elif data == kb.MY_SUBS:
        await _show_subscriptions(update, context)
    else:
        await update.callback_query.answer()


async def _send_keyno_help(update: Update, context) -> None:
    """Where the subscription number is: text, then the sample bill SMS. Changes no state."""
    if update.callback_query:
        try:
            await update.callback_query.answer()
        except BadRequest:
            log.info("callback query could not be answered (too old)")
    message = update.effective_message
    await message.reply_text(t.KEYNO_HELP)
    cache = context.application.bot_data
    file_id = cache.get("keyno_help_file_id")
    if file_id:
        await message.reply_photo(photo=file_id, reply_markup=kb.keyno_prompt())
        return
    with KEYNO_HELP_IMAGE.open("rb") as photo:
        sent = await message.reply_photo(photo=photo, reply_markup=kb.keyno_prompt())
    if getattr(sent, "photo", None):  # Telegram's id: later sends need no upload
        cache["keyno_help_file_id"] = sent.photo[-1].file_id


def _uuid(raw: str) -> uuid.UUID:
    try:
        return uuid.UUID(raw)
    except ValueError:
        return uuid.UUID(int=0)


async def _show_subscriptions(update: Update, context) -> None:
    user_id, _ = _ids(context)
    svc = _svc(context)
    subs = await svc.my_subscriptions(user_id)
    _, _, held = await svc.current(user_id)
    lines: list[str] = []
    if subs:
        lines.append(t.SUBSCRIPTIONS_HEADER)
        for i, (keyno, city, _created) in enumerate(subs, 1):
            lines.append(f"{i}. {keyno}" + (f" — {city}" if city else ""))
    else:
        lines.append(t.NO_SUBSCRIPTIONS)
    if held:
        lines.append("")
        lines.append(t.PENDING_HEADER)
        for req in held:
            lines.append(f"• {t.STATUS_LABELS.get(req.status, req.status)}")
    await _reply(update, "\n".join(lines), kb.back_to_menu())


async def on_text(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if await admin_panel.on_admin_text(update, context):  # only when an admin input is pending
        return
    user_id, cid = _ids(context)
    svc = _svc(context)
    session, _active, _held = await svc.current(user_id)
    message = update.effective_message
    raw = message.text or ""
    if session.state == "awaiting_keyno":
        if _is_stale(message):
            await message.reply_text(t.STALE_KEYNO, reply_markup=kb.keyno_prompt())
            return
        progress = await message.reply_text(t.SUBMITTING)
        out = await svc.submit_keyno(user_id, raw, cid)
        await progress.delete()
        text, markup = _render(out)
        if out.result is Result.INVALID_INPUT:
            markup = kb.keyno_prompt()
        await message.reply_text(text, reply_markup=markup)
    elif session.state == "awaiting_otp":
        try:
            await message.delete()  # do not leave the OTP in the chat history
        except Exception:  # noqa: BLE001 - deletion is best effort
            log.info("could not delete OTP message")
        if _is_stale(message):
            await message.chat.send_message(t.STALE_OTP, reply_markup=kb.cancel_only())
            return
        progress = await message.chat.send_message(t.VERIFYING)
        out = await svc.submit_otp(user_id, raw, cid)
        await progress.delete()
        text, markup = _render(out)
        if out.result is Result.INVALID_INPUT:
            markup = kb.cancel_only()
        await message.chat.send_message(text, reply_markup=markup)
    else:
        await message.reply_text(t.WELCOME_BACK, reply_markup=_menu(context))


async def on_error(update: object, context: ContextTypes.DEFAULT_TYPE) -> None:
    if isinstance(context.error, Conflict):
        # HTTP 409 from getUpdates: another process polls with the same bot token (e.g. an
        # old prototype). Only one poller may run; this one keeps retrying.
        log.critical("polling conflict: another process is using this bot token; stop it")
        return
    # Exception type only: messages/tracebacks may contain user input.
    log.error("handler error: %s", type(context.error).__name__)
    if isinstance(update, Update) and update.effective_chat:
        try:
            await context.bot.send_message(update.effective_chat.id, t.GENERIC_ERROR)
        except Exception as exc:  # noqa: BLE001 - best effort notification
            log.warning("could not send error notice: %s", type(exc).__name__)
