"""Admin console inside the user bot (callback prefix ``adm:``).

* Shown only to active admins (``hamoon.admins.telegram_id``). Every callback/message
  re-resolves the admin from the database; the services re-check the permission
  (``admin_tx``) and audit denials — hiding buttons is only cosmetics.
* Handlers parse input and render; no business rules here.
* Sensitive actions (block/unblock, add admin, change role/status) need a second
  confirmation; the pending action lives in ``chat_data`` under a one-time token.
* Subscription numbers are masked; mobiles, OTPs and tokens are never shown or logged.
  Messages that carry a number / reference / note are deleted after reading.
"""

from __future__ import annotations

import asyncio
import logging
import secrets
import time
import uuid
from datetime import UTC, datetime
from types import SimpleNamespace

from telegram import InlineKeyboardButton as B
from telegram import InlineKeyboardMarkup as M
from telegram import Update
from telegram.ext import ContextTypes

from hamoon.services.admin import AdminContext, AdminError, Forbidden, Invalid, NotFound
from hamoon.services.auth import TotpRejected
from hamoon.services.permissions import Permission, Role, has
from hamoon.services.states import EVIDENCE_TYPES

log = logging.getLogger("hamoon.bot.admin")
PREFIX = "adm:"
CONFIRM_TTL_S = 120
REVEAL_TTL_S = 60
PAGE = 8
_background: set[asyncio.Task] = set()

ROLE_FA = {"owner": "مالک", "admin": "مدیر", "support": "پشتیبان", "viewer": "ناظر"}
STATUS_FA = {
    "awaiting_consent": "منتظر رضایت", "submitting": "در حال ارسال",
    "awaiting_access_confirmation": "منتظر تأیید دسترسی",
    "awaiting_otp": "منتظر کد", "verifying": "در حال تأیید", "submission_unknown": "ثبت نامشخص",
    "withdrawn": "لغو در ربات", "verification_unknown": "تأیید نامشخص", "needs_review": "نیازمند بررسی",
    "verified": "تأییدشده", "failed": "ناموفق", "expired": "منقضی", "cancelled": "لغوشده",
}
USER_STATUS_FA = {"active": "فعال", "blocked": "مسدود", "erased": "حذف‌شده"}
FILTERS_FA = {"all": "همه", "otp": "در انتظار OTP", "review": "نامشخص / بررسی", "failed": "ناموفق / لغو",
              "verified": "تأییدشده"}
CATEGORIES_FA = {"user": "کاربر", "registration": "ثبت اشتراک", "consent": "رضایت", "karvar": "کارور",
                 "review": "بررسی", "security": "امنیت", "system": "سیستم", "admin": "مدیریت", "auth": "ورود"}
OUTCOME_FA = {"activation_confirmed": "فعال‌سازی تأیید می‌شود (ثبت اشتراک)",
              "not_registered_confirmed": "در کارور ثبت نشده (ناموفق)",
              "not_activated_confirmed": "فعال نشده و مهلت تمام شده (منقضی)"}
EVIDENCE_FA = {"karvar_panel_record": "سابقه در پنل کارور", "karvar_official_letter": "نامه رسمی کارور",
               "karvar_support_ticket": "تیکت پشتیبانی کارور"}

T_NOT_ADMIN = "⛔️ این بخش فقط برای ادمین‌های فعال است."
T_FORBIDDEN = "⛔️ دسترسی لازم برای این کار را ندارید."
T_NOT_FOUND = "موردی پیدا نشد."
T_INVALID = "درخواست پذیرفته نشد: {reason}"
T_EXPIRED = "این تأیید منقضی شده است؛ دوباره از منو اقدام کنید."
T_DONE = "✅ انجام شد."
T_CANCELLED = "لغو شد."
TOTP_INPUT_TTL_S = 60  # a TOTP message older than this is refused
DECIDE_WAIT_S = 120  # time to type the code after confirming
BLOCKER_FA = {
    "role": "نقش شما اجازه تصمیم نهایی ندارد (فقط مالک و مدیر).",
    "closed": "این پیشنهاد دیگر باز نیست.",
    "own_proposal": "پیشنهاددهنده نمی‌تواند درباره پیشنهاد خودش تصمیم بگیرد؛ ادمین دیگری باید تصمیم بگیرد.",
    "expired": "مهلت ۷ روزه این پیشنهاد تمام شده است.",
    "own_request": "این درخواست متعلق به حساب تلگرام خود شماست.",
    "no_telegram": "حساب ادمین شما به تلگرام متصل نیست.",
}
TOTP_FA = {
    "bad_totp": "کد نادرست یا تکراری است. کد جدید برنامه را بفرستید (پس از ۵ خطا، ۱۵ دقیقه قفل می‌شود).",
    "locked": "به‌دلیل تلاش‌های ناموفق، تأیید با TOTP به مدت ۱۵ دقیقه قفل شده است.",
    "mfa_not_enrolled": "TOTP برای حساب شما ثبت نشده است. از اپراتور سرور بخواهید دستور enroll-totp را اجرا کند.",
    "rate_limited": "تعداد تلاش‌ها زیاد است؛ یک دقیقه صبر کنید.",
}

# --------------------------------------------------------------------------------- helpers

REASON_FA = {
    "proposal is no longer open": "این پیشنهاد دیگر باز نیست (قبلاً تصمیم‌گیری یا منقضی شده است).",
    "proposal has expired": BLOCKER_FA["expired"],
    "request is no longer in review": "درخواست دیگر در وضعیت بررسی نیست.",
    "the Karvar pending window has not elapsed yet": "مهلت انتظار کارور هنوز تمام نشده است.",
    "the proposer cannot decide": BLOCKER_FA["own_proposal"],
    "own request": BLOCKER_FA["own_request"],
    "Telegram identity mismatch": "هویت تلگرام با حساب ادمین تطبیق ندارد.",
}


def _forbidden_text(exc) -> str:
    reason = getattr(exc, "reason", "")
    return "⛔️ " + (BLOCKER_FA.get(reason) or REASON_FA.get(reason) or T_FORBIDDEN.removeprefix("⛔️ "))


def _invalid_text(exc) -> str:
    reason = getattr(exc, "reason", "invalid")
    known = TOTP_FA.get(reason) or REASON_FA.get(reason)
    return known if known else T_INVALID.format(reason=reason)


def _fmt(ts: datetime | None) -> str:
    return ts.strftime("%Y-%m-%d %H:%M") if ts else "—"


def _btn(text: str, data: str) -> B:
    assert len(data.encode()) <= 64, data
    return B(text, callback_data=data)


def _home_row() -> list:
    return [_btn("🔙 پنل مدیریت", "adm:home")]


def _nav(prefix: str, page, extra_rows: list | None = None) -> M:
    rows = list(extra_rows or [])
    nav = []
    if page.page > 0:
        nav.append(_btn("◀️ قبلی", f"{prefix}:{page.page - 1}"))
    nav.append(_btn(f"صفحه {page.page + 1}/{page.pages}", "adm:noop"))
    if page.page + 1 < page.pages:
        nav.append(_btn("بعدی ▶️", f"{prefix}:{page.page + 1}"))
    rows.append(nav)
    rows.append(_home_row())
    return M(rows)


def _svc(context, name: str):
    return context.application.bot_data[name]


async def _send(update: Update, text: str, markup=None):
    if update.callback_query:
        try:
            await update.callback_query.answer()
        except Exception:  # noqa: BLE001 - e.g. query too old
            log.info("admin callback could not be answered")
    return await update.effective_message.reply_text(text, reply_markup=markup)


async def _resolve(update: Update, context):
    """Fresh admin lookup for EVERY admin interaction (role/status changes apply at once)."""
    user = update.effective_user
    if user is None or update.effective_chat is None or update.effective_chat.type != "private":
        return None
    return await _svc(context, "admins").active_admin_for_telegram(user.id)


def _ctx(admin) -> AdminContext:
    return AdminContext(admin.id, "admin_bot", uuid.uuid4())


async def is_admin(update: Update, context) -> bool:
    return await _resolve(update, context) is not None


def _intp(raw: str, default: int = 0) -> int:
    try:
        return max(int(raw), 0)
    except (TypeError, ValueError):
        return default


def _uuid(raw: str) -> uuid.UUID:
    try:
        return uuid.UUID(raw)
    except (TypeError, ValueError):
        raise NotFound("not found") from None


def _need(admin, permission: Permission) -> None:
    """For screens that read no data (filters, input prompts): the data calls behind them are
    checked again by the services."""
    if not has(admin.role, permission):
        raise Forbidden(permission)


def _ask_confirm(context, action: str, **args) -> str:
    token = secrets.token_hex(4)
    context.chat_data["adm_confirm"] = {"token": token, "action": action, "args": args,
                                        "until": time.monotonic() + CONFIRM_TTL_S}
    return token


def _confirm_markup(token: str) -> M:
    return M([[_btn("✅ تأیید", f"adm:ok:{token}"), _btn("❌ انصراف", "adm:no")]])


def _wait(context, kind: str) -> None:
    context.chat_data["adm_wait"] = kind


def _clear(context) -> None:
    for key in ("adm_wait", "adm_draft", "adm_confirm"):
        context.chat_data.pop(key, None)


clear_pending = _clear


# --------------------------------------------------------------------------------- screens


def _home_markup(role: str) -> M:
    items = [
        (Permission.USERS_VIEW, "👥 کاربران", "adm:u:l:0"),
        (Permission.SUBSCRIPTIONS_VIEW, "📇 اشتراک‌ها", "adm:s:l:0"),
        (Permission.REQUESTS_VIEW, "📝 درخواست‌های ثبت", "adm:r:f"),
        (Permission.REVIEW_VIEW, "⚖️ پیشنهادهای منتظر تصمیم", "adm:rv:l:0"),
        (Permission.DASHBOARD_VIEW, "📊 گزارش‌ها و آمار", "adm:st:7"),
        (Permission.AUDIT_VIEW, "🧾 تاریخچه عملیات (Audit)", "adm:a:f"),
        (Permission.ADMINS_VIEW, "🛡 ادمین‌ها و نقش‌ها", "adm:ad:l"),
        (Permission.DASHBOARD_VIEW, "⚙️ وضعیت سرویس‌ها", "adm:sys"),
    ]
    rows = [[_btn(label, data)] for perm, label, data in items if has(role, perm)]
    rows.append([_btn("🏠 منوی کاربری", "menu")])
    return M(rows)


async def show_home(update: Update, context, admin) -> None:
    _clear(context)
    await _send(update, f"🛠 پنل مدیریت هامون\nنقش شما: {ROLE_FA.get(admin.role, admin.role)}", _home_markup(admin.role))


async def _users(update, context, admin, page: int) -> None:
    pg = await _svc(context, "console").users(_ctx(admin), page)
    rows = [[_btn(f"{u.telegram_id or '—'} · {(u.first_name or '')[:14]} · {USER_STATUS_FA.get(u.status, u.status)}",
                  f"adm:u:v:{u.id}")] for u in pg.items]
    rows.append([_btn("🔎 جست‌وجو با Telegram ID", "adm:u:s")])
    await _send(update, f"👥 کاربران ({pg.total} نفر):", _nav("adm:u:l", pg, rows))


async def _user(update, context, admin, user_id: int) -> None:
    d = await _svc(context, "console").user(_ctx(admin), user_id)
    u = d.user
    lines = [f"👤 کاربر #{u.id}", f"Telegram ID: {u.telegram_id or '—'}",
             f"نام: {u.first_name or '—'}" + (f" (@{u.username})" if u.username else ""),
             f"وضعیت: {USER_STATUS_FA.get(u.status, u.status)}" + (" · ادمین" if d.is_admin else ""),
             f"اولین ورود: {_fmt(u.first_seen_at)} · آخرین فعالیت: {_fmt(u.last_seen_at)}",
             f"دفعات /start: {u.start_count} · اشتراک‌ها: {u.subscriptions} · درخواست باز: {u.open_requests}"]
    for s in d.subscriptions[:5]:
        lines.append(f"  📇 {s.masked_keyno} · {s.row.city_name or '—'}")
    rows = [[_btn("🕘 تاریخچه فعالیت", f"adm:u:h:{u.id}:0")]]
    if has(admin.role, Permission.USERS_MANAGE) and not d.is_admin and u.status in ("active", "blocked"):
        rows.append([_btn("🚫 مسدودسازی", f"adm:u:b:{u.id}") if u.status == "active"
                     else _btn("✅ رفع مسدودی", f"adm:u:ub:{u.id}")])
    rows.append([_btn("🔙 کاربران", "adm:u:l:0")])
    rows.append(_home_row())
    await _send(update, "\n".join(lines), M(rows))


def _audit_line(e) -> str:
    meta = " ".join(f"{k}={v}" for k, v in sorted((e.metadata or {}).items()))
    who = e.actor_admin or {"user": "کاربر", "system": "سیستم", "admin": "ادمین"}.get(e.actor_type, e.actor_type)
    subj = f" · کاربر {e.subject_telegram_id}" if e.subject_telegram_id else ""
    return f"• {_fmt(e.occurred_at)} {e.event_type} · {who} · {e.source}{subj}" + (f"\n   {meta}" if meta else "")


async def _user_history(update, context, admin, user_id: int, page: int) -> None:
    pg = await _svc(context, "console").user_history(_ctx(admin), user_id, page)
    text = "🕘 تاریخچه فعالیت کاربر:\n" + ("\n".join(_audit_line(e) for e in pg.items) or "رویدادی ثبت نشده است.")
    await _send(update, text, _nav(f"adm:u:h:{user_id}", pg, [[_btn("🔙 کاربر", f"adm:u:v:{user_id}")]]))


async def _subs(update, context, admin, page: int) -> None:
    pg = await _svc(context, "console").subscriptions(_ctx(admin), page)
    rows = [[_btn(f"{m.masked_keyno} · {m.row.city_name or '—'} · {m.row.owner_telegram_id or '—'}",
                  f"adm:s:v:{m.row.public_id}")] for m in pg.items]
    rows.append([_btn("🔎 جست‌وجو با شماره اشتراک", "adm:s:s")])
    await _send(update, f"📇 اشتراک‌های ثبت‌شده ({pg.total}):", _nav("adm:s:l", pg, rows))


async def _sub(update, context, admin, public_id: uuid.UUID) -> None:
    d = await _svc(context, "console").subscription(_ctx(admin), public_id)
    r = d.sub.row
    source = {"verify_otp_response": "تأیید OTP", "review_resolution": "تأیید دوادمینه"}.get(r.source, r.source)
    lines = [f"📇 اشتراک {d.sub.masked_keyno}", "وضعیت: فعال در کارور", f"مبنای ثبت: {source}",
             f"مالک: کاربر #{r.owner_user_id} (Telegram {r.owner_telegram_id or '—'})",
             f"شهر / نوع مصرف: {r.city_name or '—'} / {r.usage_type or '—'}", f"ثبت: {_fmt(r.created_at)}",
             f"نمایش برای کاربر: {'بله' if r.listing_state == 'listed' else 'خیر'}"]
    if d.history:
        lines.append("\nتاریخچه ثبت و تغییر وضعیت:")
        lines += [_audit_line(e) for e in d.history[:10]]
    rows = []
    if has(admin.role, Permission.USERS_VIEW):
        rows.append([_btn("👤 مالک اشتراک", f"adm:u:v:{r.owner_user_id}")])
    rows += [[_btn("🔙 اشتراک‌ها", "adm:s:l:0")], _home_row()]
    await _send(update, "\n".join(lines), M(rows))


async def _request_filters(update, context, admin) -> None:
    _need(admin, Permission.REQUESTS_VIEW)
    rows = [[_btn(label, f"adm:r:l:{key}:0")] for key, label in FILTERS_FA.items()]
    rows.append(_home_row())
    await _send(update, "📝 درخواست‌های ثبت اشتراک — یک فیلتر انتخاب کنید:", M(rows))


async def _requests(update, context, admin, flt: str, page: int) -> None:
    pg = await _svc(context, "console").requests(_ctx(admin), flt, page)
    rows = [[_btn(f"{STATUS_FA.get(r.status, r.status)} · {r.telegram_id or '—'} · {_fmt(r.status_changed_at)[5:]}",
                  f"adm:r:v:{r.public_id}")] for r in pg.items]
    rows.append([_btn("🔙 فیلترها", "adm:r:f")])
    await _send(update, f"📝 درخواست‌ها — {FILTERS_FA.get(flt, flt)} ({pg.total}):", _nav(f"adm:r:l:{flt}", pg, rows))


async def _request(update, context, admin, request_id: uuid.UUID) -> None:
    view = await _svc(context, "review").case_view(_ctx(admin), request_id)
    c = view.case
    lines = [f"📄 درخواست {str(c.request_public_id)[:8]}", f"وضعیت: {STATUS_FA.get(c.status, c.status)}",
             f"دلیل: {c.hold_reason or c.close_reason or '—'}", f"شماره اشتراک: {view.masked_keyno}",
             f"شهر: {c.city_name or '—'}", f"ایجاد: {_fmt(c.created_at)} · ارسال به کارور: {_fmt(c.submitted_at)}",
             f"پایان مهلت کارور: {_fmt(c.server_expires_at)} · ارسال کد: {c.verify_call_count}",
             f"آخرین HTTP کارور: {c.last_http_status or '—'}",
             f"اشتراک ثبت‌شده برای این شماره: {'بله' if view.has_subscription else 'خیر'}"]
    for r in view.resolutions:
        lines.append(f"• پیشنهاد {r.state}: {OUTCOME_FA.get(r.outcome, r.outcome)} · {r.proposed_by_name}"
                     + (f" · تصمیم: {r.decided_by_name}" if r.decided_by_name else ""))
    rows = []
    if has(admin.role, Permission.REQUESTS_VIEW_SENSITIVE):
        rows.append([_btn("🔓 نمایش شماره کامل (ثبت در Audit)", f"adm:r:x:{request_id}")])
    pending = next((r for r in view.resolutions if r.state == "pending"), None)
    if pending is None and view.allowed_outcomes and has(admin.role, Permission.REVIEW_PROPOSE):
        context.chat_data[f"adm_outcomes:{request_id}"] = view.allowed_outcomes
        rows.append([_btn("✍️ ثبت پیشنهاد تعیین تکلیف", f"adm:r:p:{request_id}")])
    if pending is not None:
        lines.append("ℹ️ تأیید یا رد نهایی پیشنهاد فقط توسط ادمین دوم با نشست دومرحله‌ای امکان‌پذیر است.")
    rows += [[_btn("🔙 درخواست‌ها", "adm:r:f")], _home_row()]
    await _send(update, "\n".join(lines), M(rows))


async def _delete_later(message, seconds: int) -> None:
    await asyncio.sleep(seconds)
    try:
        await message.delete()
    except Exception:  # noqa: BLE001 - best effort
        log.info("could not delete revealed message")


async def _reveal(update, context, admin, request_id: uuid.UUID) -> None:
    keyno = await _svc(context, "review").reveal_keyno(_ctx(admin), request_id)
    sent = await _send(update, f"🔓 شماره کامل: {keyno}\n(پس از {REVEAL_TTL_S} ثانیه حذف می‌شود؛ در Audit ثبت شد.)")
    task = asyncio.create_task(_delete_later(sent, REVEAL_TTL_S))
    _background.add(task)
    task.add_done_callback(_background.discard)


async def _pending(update, context, admin, page: int) -> None:
    rows_, total = await _svc(context, "review").pending(_ctx(admin), page, PAGE)
    pages = max(1, (total + PAGE - 1) // PAGE)
    pg = SimpleNamespace(page=min(page, pages - 1), pages=pages)

    def label(i) -> str:
        outcome = OUTCOME_FA.get(i.outcome, i.outcome)[:22]
        return f"{outcome} · {i.proposed_by_name[:12]} · تا {_fmt(i.expires_at)[5:10]}"

    rows = [[_btn(label(i), f"adm:rv:v:{i.resolution_public_id}")] for i in rows_]
    await _send(update, f"⚖️ پیشنهادهای منتظر تصمیم ({total}):" + ("" if total else "\nموردی وجود ندارد."),
                _nav("adm:rv:l", pg, rows))


async def _pending_view(update, context, admin, pid: uuid.UUID) -> None:
    v = await _svc(context, "review").pending_view(_ctx(admin), pid)
    r = v.resolution
    lines = [f"⚖️ پیشنهاد {str(r.public_id)[:8]}", f"نتیجه پیشنهادی: {OUTCOME_FA.get(r.outcome, r.outcome)}",
             f"وضعیت پیشنهاد: {r.state}", f"پیشنهاددهنده: {r.proposed_by_name} · {_fmt(r.proposed_at)}",
             f"مهلت تصمیم: {_fmt(r.expires_at)}",
             f"درخواست: {str(v.request_public_id)[:8]} · {STATUS_FA.get(v.request_status, v.request_status)}",
             f"شماره اشتراک: {v.masked_keyno}",
             "مدارک: " + (", ".join(EVIDENCE_FA.get(e, e) for e in v.evidence_types) or "—")]
    rows = []
    if has(admin.role, Permission.REQUESTS_VIEW_SENSITIVE):
        rows.append([_btn("🔓 نمایش یادداشت و مرجع مدرک (ثبت در Audit)", f"adm:rv:x:{r.public_id}")])
    if v.can_decide and v.totp_ready:
        rows.append([_btn("✅ تأیید نهایی", f"adm:rv:a:{r.public_id}"), _btn("⛔️ رد", f"adm:rv:j:{r.public_id}")])
    elif v.can_decide:
        lines.append("ℹ️ " + TOTP_FA["mfa_not_enrolled"])
    elif v.blocker:
        lines.append("ℹ️ " + BLOCKER_FA.get(v.blocker, v.blocker))
    rows += [[_btn("🔙 فهرست پیشنهادها", "adm:rv:l:0")], _home_row()]
    await _send(update, "\n".join(lines), M(rows))


async def _pending_reveal(update, context, admin, pid: uuid.UUID) -> None:
    d = await _svc(context, "review").resolution_detail(_ctx(admin), pid)
    text = "🔓 یادداشت پیشنهاد:\n" + d.note + "\n\nمدارک:\n" + "\n".join(
        f"• {EVIDENCE_FA.get(t, t)}: {ref} ({by})" for t, ref, by, _at in d.evidence)
    sent = await _send(update, text[:3500] + f"\n\n(پس از {REVEAL_TTL_S} ثانیه حذف می‌شود؛ در Audit ثبت شد.)")
    task = asyncio.create_task(_delete_later(sent, REVEAL_TTL_S))
    _background.add(task)
    task.add_done_callback(_background.discard)


async def _ask_decision(update, context, admin, pid: uuid.UUID, approve: bool) -> None:
    _need(admin, Permission.REVIEW_DECIDE)
    v = await _svc(context, "review").pending_view(_ctx(admin), pid)  # server-side re-check (display hint)
    if not v.can_decide:
        raise Forbidden(Permission.REVIEW_DECIDE, v.blocker or "forbidden")
    if not v.totp_ready:
        raise Invalid("mfa_not_enrolled")
    token = _ask_confirm(context, "decide", pid=str(pid), approve=approve)
    verb = "تأیید نهایی" if approve else "رد"
    await _send(update, f"آیا پیشنهاد «{OUTCOME_FA.get(v.resolution.outcome, v.resolution.outcome)}» {verb} شود؟\n"
                        "پس از تأیید، کد ۶ رقمی TOTP از شما خواسته می‌شود.", _confirm_markup(token))


async def _stats(update, context, admin, days: int) -> None:
    s = await _svc(context, "console").stats(_ctx(admin), days)
    by = s.requests_by_status
    unknown = sum(by.get(k, 0) for k in ("submission_unknown", "verification_unknown", "needs_review"))
    lines = ["📊 گزارش‌ها و آمار", f"کاربران: {s.users} · فعال (۷ روز): {s.active_users_7d} · مسدود: {s.blocked_users}",
             f"اشتراک‌های ثبت‌شده: {s.subscriptions}",
             f"درخواست‌ها: موفق {by.get('verified', 0)} · ناموفق {by.get('failed', 0)} · نامشخص/بررسی {unknown}"
             f" · منقضی {by.get('expired', 0)} · لغو {by.get('cancelled', 0) + by.get('withdrawn', 0)}",
             f"\nروزانه ({days} روز اخیر): تاریخ — کاربر جدید / درخواست / موفق / ناموفق‌یا‌نامشخص"]
    lines += [f"{d} — {nu} / {nr} / {ok} / {bad}" for d, nu, nr, ok, bad in s.per_day]
    rows = [[_btn("۷ روز", "adm:st:7"), _btn("۳۰ روز", "adm:st:30"), _btn("۹۰ روز", "adm:st:90")], _home_row()]
    await _send(update, "\n".join(lines)[:3900], M(rows))


async def _audit_filters(update, context, admin) -> None:
    _need(admin, Permission.AUDIT_VIEW)
    cats = list(CATEGORIES_FA.items())
    rows = [[_btn("همه رویدادها", "adm:a:l:all:7:0")]]
    rows += [[_btn(label, f"adm:a:l:{key}:7:0") for key, label in cats[i:i + 3]] for i in range(0, len(cats), 3)]
    rows.append([_btn("🔎 بر اساس Telegram ID کاربر", "adm:a:u")])
    rows.append(_home_row())
    await _send(update, "🧾 تاریخچه عملیات — دسته را انتخاب کنید (پیش‌فرض ۷ روز اخیر):", M(rows))


async def _audit(update, context, admin, cat: str, days: int, page: int, telegram_id: int | None = None) -> None:
    pg = await _svc(context, "console").audit(_ctx(admin), category=None if cat == "all" else cat,
                                              days=days or None, telegram_id=telegram_id, page=page)
    title = CATEGORIES_FA.get(cat, "همه") if telegram_id is None else f"کاربر {telegram_id}"
    text = f"🧾 Audit — {title} — {days} روز ({pg.total}):\n" + (
        "\n".join(_audit_line(e) for e in pg.items) or "رویدادی ثبت نشده است.")
    prefix = f"adm:a:l:{cat}:{days}" if telegram_id is None else f"adm:a:t:{telegram_id}:{days}"
    day_rows = [[_btn(f"{d} روز", (f"adm:a:l:{cat}:{d}:0" if telegram_id is None else f"adm:a:t:{telegram_id}:{d}:0"))
                 for d in (1, 7, 30, 90)], [_btn("🔙 دسته‌ها", "adm:a:f")]]
    await _send(update, text[:3900], _nav(prefix, pg, day_rows))


def _admin_label(a) -> str:
    return f"{a.display_name[:18]} · {ROLE_FA.get(a.role, a.role)} · {'فعال' if a.status == 'active' else 'غیرفعال'}"


async def _admins(update, context, admin) -> None:
    items = await _svc(context, "admins").list_admins(_ctx(admin))
    rows = [[_btn(_admin_label(a), f"adm:ad:v:{a.public_id}")] for a in items]
    if has(admin.role, Permission.ADMINS_MANAGE):
        rows.append([_btn("➕ افزودن ادمین با Telegram ID", "adm:ad:n")])
    rows.append(_home_row())
    await _send(update, f"🛡 ادمین‌ها ({len(items)}):", M(rows))


async def _admin_view(update, context, admin, public_id: uuid.UUID) -> None:
    a = await _svc(context, "admins").admin_detail(_ctx(admin), public_id)
    lines = [f"🛡 {a.display_name}", f"نقش: {ROLE_FA.get(a.role, a.role)}",
             f"وضعیت: {'فعال' if a.status == 'active' else 'غیرفعال'}", f"Telegram: {a.telegram_id or '—'}",
             f"ایجاد: {_fmt(a.created_at)}"]
    rows = []
    if has(admin.role, Permission.ADMINS_MANAGE) and a.id != admin.id:
        rows.append([_btn(f"نقش: {ROLE_FA[r.value]}", f"adm:ad:r:{a.public_id}:{r.value}")
                     for r in Role if r.value != a.role][:2])
        rows.append([_btn(f"نقش: {ROLE_FA[r.value]}", f"adm:ad:r:{a.public_id}:{r.value}")
                     for r in Role if r.value != a.role][2:])
        rows.append([_btn("⛔️ غیرفعال‌سازی", f"adm:ad:d:{a.public_id}") if a.status == "active"
                     else _btn("✅ فعال‌سازی دوباره", f"adm:ad:e:{a.public_id}")])
    elif a.id == admin.id:
        lines.append("ℹ️ نقش و وضعیت خودتان را نمی‌توانید تغییر دهید.")
    rows = [r for r in rows if r] + [[_btn("🔙 ادمین‌ها", "adm:ad:l")], _home_row()]
    await _send(update, "\n".join(lines), M(rows))


async def _system(update, context, admin) -> None:
    st, enabled = await _svc(context, "console").status(_ctx(admin))
    started = context.application.bot_data.get("started_at")
    uptime = f"{int((time.time() - started) // 60)} دقیقه" if started else "—"
    last = st.last_karvar_call
    lines = ["⚙️ وضعیت سرویس‌ها", f"دیتابیس: {'✅ متصل' if st.db_ok else '❌ خطا'}",
             f"ربات: ✅ فعال (مدت اجرا: {uptime})",
             "عملیات واقعی کارور (Feature Flag): " + (", ".join(enabled) if enabled else "❌ همه غیرفعال"),
             ("آخرین تماس با کارور: " + (f"{last[0]} · {last[1]} · HTTP {last[2] or '—'} · {_fmt(last[3])}"
                                          if last else "ثبت نشده")),
             f"تماس‌های کارور در ۲۴ ساعت: {st.karvar_calls_24h}", f"درخواست‌های در انتظار بررسی: {st.open_reviews}"]
    for job, (status, at) in sorted(st.worker_last.items()):
        lines.append(f"Worker {job}: {status} · {_fmt(at)}")
    if not st.worker_last:
        lines.append("Worker: اجرای ثبت‌شده‌ای با کار واقعی وجود ندارد (اجراهای بی‌کار ثبت نمی‌شوند).")
    await _send(update, "\n".join(lines), M([[_btn("🔄 بروزرسانی", "adm:sys")], _home_row()]))


# --------------------------------------------------------------------------------- dispatch


async def _confirmed(update, context, admin, token: str) -> None:
    pending = context.chat_data.pop("adm_confirm", None)
    if not pending or pending["token"] != token or time.monotonic() > pending["until"]:
        await _send(update, T_EXPIRED, M([_home_row()]))
        return
    action, args = pending["action"], pending["args"]
    ctx = _ctx(admin)
    if action == "block":
        await _svc(context, "console").set_user_blocked(ctx, args["user_id"], args["blocked"])
        await _send(update, T_DONE, M([[_btn("👤 کاربر", f"adm:u:v:{args['user_id']}")], _home_row()]))
    elif action == "role":
        await _svc(context, "admins").change_role(ctx, uuid.UUID(args["pid"]), args["role"])
        await _send(update, T_DONE, M([[_btn("🛡 ادمین", f"adm:ad:v:{args['pid']}")], _home_row()]))
    elif action == "status":
        await _svc(context, "admins").set_status(ctx, uuid.UUID(args["pid"]), args["status"])
        await _send(update, T_DONE, M([[_btn("🛡 ادمین", f"adm:ad:v:{args['pid']}")], _home_row()]))
    elif action == "new_admin":
        await _svc(context, "admins").create_telegram_admin(ctx, telegram_id=args["telegram_id"], role=args["role"])
        await _send(update, T_DONE + " ادمین جدید پس از ارسال /start به ربات، «پنل مدیریت» را می‌بیند.",
                    M([[_btn("🛡 ادمین‌ها", "adm:ad:l")], _home_row()]))
    elif action == "decide":
        context.chat_data["adm_draft"] = {"step": "totp", "pid": args["pid"], "approve": args["approve"],
                                          "until": time.monotonic() + DECIDE_WAIT_S}
        _wait(context, "totp")
        await _send(update, "🔐 کد ۶ رقمی برنامه احراز هویت (TOTP) را بفرستید.\n"
                            f"پیام شما بلافاصله حذف می‌شود؛ کد باید ظرف {DECIDE_WAIT_S // 60} دقیقه ارسال شود.",
                    M([[_btn("❌ انصراف", "adm:no")]]))
    elif action == "propose":
        await _svc(context, "review").propose(ctx, uuid.UUID(args["request"]), outcome=args["outcome"],
                                              note=args["note"], evidence=[(args["etype"], args["ref"])])
        await _send(update, "✅ پیشنهاد ثبت شد و منتظر تأیید ادمین دوم است (حداکثر ۷ روز).", M([_home_row()]))


async def _route(update, context, admin, parts: list[str]) -> None:  # noqa: C901 - flat dispatcher
    head = parts[0]
    if head == "home":
        await show_home(update, context, admin)
    elif head == "noop":
        await update.callback_query.answer()
    elif head == "no":
        _clear(context)
        await _send(update, T_CANCELLED, M([_home_row()]))
    elif head == "ok":
        await _confirmed(update, context, admin, parts[1])
    elif head == "u":
        op = parts[1]
        if op == "l":
            await _users(update, context, admin, _intp(parts[2]))
        elif op == "s":
            _need(admin, Permission.USERS_VIEW)
            _wait(context, "user_search")
            await _send(update, "Telegram ID کاربر را بفرستید (فقط عدد):", M([[_btn("❌ انصراف", "adm:no")]]))
        elif op == "v":
            await _user(update, context, admin, _intp(parts[2]))
        elif op == "h":
            await _user_history(update, context, admin, _intp(parts[2]), _intp(parts[3]))
        elif op in ("b", "ub"):
            _need(admin, Permission.USERS_MANAGE)
            uid, blocked = _intp(parts[2]), op == "b"
            token = _ask_confirm(context, "block", user_id=uid, blocked=blocked)
            await _send(update, f"آیا کاربر #{uid} {'مسدود' if blocked else 'رفع مسدودی'} شود؟", _confirm_markup(token))
    elif head == "s":
        op = parts[1]
        if op == "l":
            await _subs(update, context, admin, _intp(parts[2]))
        elif op == "s":
            _need(admin, Permission.SUBSCRIPTIONS_VIEW)
            _wait(context, "sub_search")
            await _send(update, "شماره اشتراک را بفرستید (پیام پس از خواندن حذف می‌شود):",
                        M([[_btn("❌ انصراف", "adm:no")]]))
        elif op == "v":
            await _sub(update, context, admin, _uuid(parts[2]))
    elif head == "r":
        op = parts[1]
        if op == "f":
            await _request_filters(update, context, admin)
        elif op == "l":
            await _requests(update, context, admin, parts[2], _intp(parts[3]))
        elif op == "v":
            await _request(update, context, admin, _uuid(parts[2]))
        elif op == "x":
            await _reveal(update, context, admin, _uuid(parts[2]))
        elif op == "p":
            _need(admin, Permission.REVIEW_PROPOSE)
            rid = parts[2]
            outcomes = context.chat_data.get(f"adm_outcomes:{rid}") or []
            if not outcomes:
                raise Invalid("no outcome is possible for this request")
            context.chat_data["adm_draft"] = {"request": rid, "step": "outcome"}
            rows = [[_btn(OUTCOME_FA[o], f"adm:po:{o}")] for o in outcomes] + [[_btn("❌ انصراف", "adm:no")]]
            await _send(update, "✍️ نتیجه‌ی پیشنهادی را انتخاب کنید:", M(rows))
    elif head == "po":
        draft = context.chat_data.get("adm_draft")
        if not draft or draft["step"] != "outcome" or parts[1] not in (
                context.chat_data.get(f"adm_outcomes:{draft['request']}") or []):
            raise Invalid("outcome not allowed")
        draft.update(outcome=parts[1], step="etype")
        rows = [[_btn(EVIDENCE_FA[e], f"adm:pe:{e}")] for e in EVIDENCE_TYPES] + [[_btn("❌ انصراف", "adm:no")]]
        await _send(update, "نوع مدرک رسمی را انتخاب کنید:", M(rows))
    elif head == "pe":
        draft = context.chat_data.get("adm_draft")
        if not draft or draft["step"] != "etype" or parts[1] not in EVIDENCE_TYPES:
            raise Invalid("evidence type not allowed")
        draft.update(etype=parts[1], step="ref")
        _wait(context, "ref")
        await _send(update, "شماره مرجع مدرک را بفرستید (حداکثر ۶۴ بایت، یک خط؛ پیام حذف می‌شود):",
                    M([[_btn("❌ انصراف", "adm:no")]]))
    elif head == "rv":
        op = parts[1]
        if op == "l":
            await _pending(update, context, admin, _intp(parts[2]))
        elif op == "v":
            await _pending_view(update, context, admin, _uuid(parts[2]))
        elif op == "x":
            await _pending_reveal(update, context, admin, _uuid(parts[2]))
        elif op in ("a", "j"):
            await _ask_decision(update, context, admin, _uuid(parts[2]), op == "a")
    elif head == "st":
        await _stats(update, context, admin, _intp(parts[1], 7))
    elif head == "a":
        op = parts[1]
        if op == "f":
            await _audit_filters(update, context, admin)
        elif op == "l":
            await _audit(update, context, admin, parts[2], _intp(parts[3], 7), _intp(parts[4]))
        elif op == "t":
            await _audit(update, context, admin, "all", _intp(parts[3], 7), _intp(parts[4]), _intp(parts[2]))
        elif op == "u":
            _need(admin, Permission.AUDIT_VIEW)
            _wait(context, "audit_user")
            await _send(update, "Telegram ID کاربر را بفرستید (فقط عدد):", M([[_btn("❌ انصراف", "adm:no")]]))
    elif head == "ad":
        op = parts[1]
        if op == "l":
            await _admins(update, context, admin)
        elif op == "v":
            await _admin_view(update, context, admin, _uuid(parts[2]))
        elif op in ("r", "d", "e", "n"):
            _need(admin, Permission.ADMINS_MANAGE)
            if op == "n":
                _wait(context, "admin_new")
                await _send(update, "Telegram ID ادمین جدید را بفرستید (فقط عدد):", M([[_btn("❌ انصراف", "adm:no")]]))
            elif op == "r":
                pid, role = str(_uuid(parts[2])), Role(parts[3]).value
                token = _ask_confirm(context, "role", pid=pid, role=role)
                await _send(update, f"نقش این ادمین به «{ROLE_FA[role]}» تغییر کند؟", _confirm_markup(token))
            else:
                pid, status = str(_uuid(parts[2])), "disabled" if op == "d" else "active"
                token = _ask_confirm(context, "status", pid=pid, status=status)
                verb = "غیرفعال" if op == "d" else "دوباره فعال"
                await _send(update, f"این ادمین {verb} شود؟", _confirm_markup(token))
        elif op == "nr":
            _need(admin, Permission.ADMINS_MANAGE)
            tg, role = _intp(parts[2]), Role(parts[3]).value
            token = _ask_confirm(context, "new_admin", telegram_id=tg, role=role)
            await _send(update, f"Telegram {tg} با نقش «{ROLE_FA[role]}» به ادمین‌ها اضافه شود؟", _confirm_markup(token))
    elif head == "sys":
        await _system(update, context, admin)
    else:
        await update.callback_query.answer()


async def on_admin_callback(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    data = update.callback_query.data or ""
    admin = await _resolve(update, context)
    if admin is None:
        log.warning("admin callback from a non-admin rejected")
        await _send(update, T_NOT_ADMIN)
        return
    try:
        await _route(update, context, admin, data[len(PREFIX):].split(":"))
    except Forbidden as exc:
        await _send(update, _forbidden_text(exc), M([_home_row()]))
    except NotFound:
        await _send(update, T_NOT_FOUND, M([_home_row()]))
    except Invalid as exc:
        await _send(update, _invalid_text(exc), M([_home_row()]))
    except (AdminError, ValueError, IndexError):
        await _send(update, T_INVALID.format(reason="invalid request"), M([_home_row()]))


async def _decide_with_totp(update, context, admin, code: str) -> None:
    send = update.effective_message.chat.send_message
    draft = context.chat_data.pop("adm_draft", None)
    if not draft or draft.get("step") != "totp" or time.monotonic() > draft["until"]:
        await send(T_EXPIRED, reply_markup=M([_home_row()]))
        return
    sent_at = getattr(update.effective_message, "date", None)
    if not isinstance(sent_at, datetime) or (datetime.now(UTC) - sent_at).total_seconds() > TOTP_INPUT_TTL_S:
        await send("این کد دیر رسیده و پذیرفته نشد. دوباره از فهرست پیشنهادها اقدام کنید.",
                   reply_markup=M([[_btn("⚖️ پیشنهادها", "adm:rv:l:0")], _home_row()]))
        return
    pid = uuid.UUID(draft["pid"])
    try:
        status = await _svc(context, "review").decide_via_telegram(
            _ctx(admin), pid, approve=draft["approve"], code=code, telegram_id=update.effective_user.id)
    except TotpRejected as exc:
        if exc.reason == "bad_totp":  # allow another code for the same decision
            context.chat_data["adm_draft"] = draft
            _wait(context, "totp")
        await send("🔐 " + TOTP_FA.get(exc.reason, exc.reason),
                   reply_markup=M([[_btn("❌ انصراف", "adm:no")]] if exc.reason == "bad_totp" else [_home_row()]))
        return
    if draft["approve"]:
        result = {"verified": "درخواست تأیید و اشتراک برای کاربر ثبت شد.",
                  "failed": "درخواست به‌عنوان «ثبت نشده» بسته شد.",
                  "expired": "درخواست به‌عنوان «منقضی» بسته شد."}.get(str(status), str(status))
        text = "✅ پیشنهاد تأیید شد. " + result
    else:
        text = "⛔️ پیشنهاد رد شد. درخواست همچنان در صف بررسی می‌ماند."
    await send(text + "\nنشست تأیید یک‌بارمصرف بود و بسته شد.",
               reply_markup=M([[_btn("⚖️ پیشنهادها", "adm:rv:l:0")], _home_row()]))


def _mask_ref(ref: str) -> str:
    return ref[:2] + "•" * max(len(ref) - 4, 0) + ref[-2:] if len(ref) > 4 else "•" * len(ref)


async def on_admin_text(update: Update, context: ContextTypes.DEFAULT_TYPE) -> bool:
    """Handles admin text input (search, new admin id, review drafts). Returns False when the
    message is not for the admin console (normal user flow continues)."""
    kind = context.chat_data.get("adm_wait")
    if not kind:
        return False
    admin = await _resolve(update, context)
    message = update.effective_message
    raw = (message.text or "").strip()
    if kind in ("sub_search", "ref", "note", "totp"):
        try:
            await message.delete()  # numbers / references / notes never stay in the chat
        except Exception:  # noqa: BLE001 - best effort
            log.info("could not delete admin input")
    if admin is None:
        _clear(context)
        await message.chat.send_message(T_NOT_ADMIN)
        return True
    context.chat_data.pop("adm_wait", None)
    send = message.chat.send_message
    try:
        if kind == "user_search":
            if not raw.isdigit():
                raise Invalid("Telegram ID must be digits")
            user = await _svc(context, "console").user_by_telegram(_ctx(admin), int(raw))
            await send(f"کاربر پیدا شد: #{user.id}", reply_markup=M([[_btn("👤 مشاهده", f"adm:u:v:{user.id}")],
                                                                     _home_row()]))
        elif kind == "audit_user":
            if not raw.isdigit():
                raise Invalid("Telegram ID must be digits")
            await send("فیلتر کاربر اعمال شد:", reply_markup=M([[_btn("🧾 نمایش", f"adm:a:t:{int(raw)}:30:0")],
                                                                _home_row()]))
        elif kind == "sub_search":
            m = await _svc(context, "console").find_subscription(_ctx(admin), raw)
            await send(f"اشتراک پیدا شد: {m.masked_keyno}",
                       reply_markup=M([[_btn("📇 مشاهده", f"adm:s:v:{m.row.public_id}")], _home_row()]))
        elif kind == "admin_new":
            _need(admin, Permission.ADMINS_MANAGE)
            if not raw.isdigit() or not 0 < int(raw) < 10**15:
                raise Invalid("Telegram ID must be digits")
            rows = [[_btn(ROLE_FA[r.value], f"adm:ad:nr:{int(raw)}:{r.value}")] for r in Role]
            await send(f"نقش ادمین جدید (Telegram {int(raw)}) را انتخاب کنید:",
                       reply_markup=M(rows + [[_btn("❌ انصراف", "adm:no")]]))
        elif kind == "ref":
            draft = context.chat_data.get("adm_draft")
            if not draft or draft.get("step") != "ref":
                raise Invalid("no draft")
            draft.update(ref=raw, step="note")
            _wait(context, "note")
            await send("دلیل و توضیح پیشنهاد را بفرستید (حداکثر ۴۰۰ بایت؛ پیام حذف می‌شود):",
                       reply_markup=M([[_btn("❌ انصراف", "adm:no")]]))
        elif kind == "totp":
            await _decide_with_totp(update, context, admin, raw)
        elif kind == "note":
            draft = context.chat_data.pop("adm_draft", None)
            if not draft or draft.get("step") != "note":
                raise Invalid("no draft")
            token = _ask_confirm(context, "propose", request=draft["request"], outcome=draft["outcome"],
                                 etype=draft["etype"], ref=draft["ref"], note=raw)
            await send(f"پیشنهاد ثبت شود؟\nنتیجه: {OUTCOME_FA[draft['outcome']]}\nمدرک: {EVIDENCE_FA[draft['etype']]}\n"
                       f"شماره مرجع: {_mask_ref(draft['ref'])}\nپس از ثبت، ادمین دیگری باید آن را تأیید یا رد کند.",
                       reply_markup=_confirm_markup(token))
    except Forbidden as exc:
        await send(_forbidden_text(exc), reply_markup=M([_home_row()]))
    except NotFound:
        await send(T_NOT_FOUND, reply_markup=M([_home_row()]))
    except (Invalid, AdminError) as exc:
        await send(_invalid_text(exc), reply_markup=M([_home_row()]))
    return True
