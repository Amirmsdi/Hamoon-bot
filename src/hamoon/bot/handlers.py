"""Telegram handlers: parse input, call the service, render the result.

No business rules here. Message text (subscription numbers, OTPs) is never
logged; OTP messages are deleted from the chat after reading.
"""

from __future__ import annotations

import logging
import uuid

from telegram import Update
from telegram.ext import ApplicationHandlerStop, ContextTypes

from hamoon.bot import keyboards as kb
from hamoon.bot import texts as t
from hamoon.services.registration import Outcome, RegistrationService, Result
from hamoon.services.states import Status

log = logging.getLogger("hamoon.bot")


def _svc(context: ContextTypes.DEFAULT_TYPE) -> RegistrationService:
    return context.application.bot_data["service"]


async def gate(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    """Group -1: only allow-listed Telegram ids reach any handler."""
    user = update.effective_user
    allowed: frozenset[int] = context.application.bot_data["allowed_ids"]
    if user is None or user.id not in allowed:
        log.warning("update from non-allowlisted user rejected")
        await context.application.bot_data["audit_denied"]()
        if update.effective_chat and update.effective_chat.type == "private" and update.effective_message:
            await update.effective_message.reply_text(t.NOT_ALLOWED)
        raise ApplicationHandlerStop
    context.chat_data["cid"] = uuid.uuid4()
    user_id, created = await _svc(context).touch_user(user)
    context.chat_data["user_id"] = user_id
    # A user row created by this very update means this is the first contact ever.
    context.chat_data["first_contact"] = created


def _ids(context) -> tuple[int, uuid.UUID]:
    return context.chat_data["user_id"], context.chat_data["cid"]


async def start(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    user_id, cid = _ids(context)
    first_time = bool(context.chat_data.pop("first_contact", False))
    await _svc(context).record_start(user_id, first_time=first_time, cid=cid)
    await update.effective_message.reply_text(
        t.WELCOME_NEW if first_time else t.WELCOME_BACK, reply_markup=kb.main_menu()
    )


async def help_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    await _reply(update, t.HELP, kb.back_to_menu())


async def _reply(update: Update, text: str, markup=None) -> None:
    if update.callback_query:
        await update.callback_query.answer()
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
    svc = _svc(context)
    if data == kb.MENU:
        await _reply(update, t.WELCOME_BACK, kb.main_menu())
    elif data == kb.HELP:
        await help_cmd(update, context)
    elif data == kb.REGISTER:
        out = await svc.begin_registration(user_id)
        if out.result is Result.CONSENT_REQUIRED:
            await _reply(update, out.consent_text, kb.consent())
        else:
            await _reply(update, *_render(out))
    elif data in (kb.CONSENT_YES, kb.CONSENT_NO):
        accepted = data == kb.CONSENT_YES
        out = await svc.consent_decision(user_id, accepted, cid)
        if out.result is not Result.OK:
            await _reply(update, *_render(out))
        elif accepted:
            await _reply(update, t.ASK_KEYNO, kb.cancel_only())
        else:
            await _reply(update, t.CONSENT_DECLINED, kb.back_to_menu())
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
    user_id, cid = _ids(context)
    svc = _svc(context)
    session, _active, _held = await svc.current(user_id)
    message = update.effective_message
    raw = message.text or ""
    if session.state == "awaiting_keyno":
        progress = await message.reply_text(t.SUBMITTING)
        out = await svc.submit_keyno(user_id, raw, cid)
        await progress.delete()
        text, markup = _render(out)
        if out.result is Result.INVALID_INPUT:
            markup = kb.cancel_only()
        await message.reply_text(text, reply_markup=markup)
    elif session.state == "awaiting_otp":
        try:
            await message.delete()  # do not leave the OTP in the chat history
        except Exception:  # noqa: BLE001 - deletion is best effort
            log.info("could not delete OTP message")
        progress = await message.chat.send_message(t.VERIFYING)
        out = await svc.submit_otp(user_id, raw, cid)
        await progress.delete()
        text, markup = _render(out)
        if out.result is Result.INVALID_INPUT:
            markup = kb.cancel_only()
        await message.chat.send_message(text, reply_markup=markup)
    else:
        await message.reply_text(t.WELCOME_BACK, reply_markup=kb.main_menu())


async def on_error(update: object, context: ContextTypes.DEFAULT_TYPE) -> None:
    # Exception type only: messages/tracebacks may contain user input.
    log.error("handler error: %s", type(context.error).__name__)
    if isinstance(update, Update) and update.effective_chat:
        try:
            await context.bot.send_message(update.effective_chat.id, t.GENERIC_ERROR)
        except Exception as exc:  # noqa: BLE001 - best effort notification
            log.warning("could not send error notice: %s", type(exc).__name__)
