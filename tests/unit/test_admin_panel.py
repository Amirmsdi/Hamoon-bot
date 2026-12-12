"""Telegram admin console (bot/admin_panel.py) with fake Telegram objects and a fake backend.

The fake backend enforces the real permission matrix per acting admin (like ``admin_tx``),
so these tests pin: who sees which menu, that hidden actions are refused server-side,
two-step confirmation, cancel/back paths, pagination and that no full subscription
number / reference ever appears in a bot message or log line.
"""

from __future__ import annotations

import logging
import time
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from types import SimpleNamespace

import pytest

from hamoon.bot import admin_panel as ap
from hamoon.bot import handlers as h
from hamoon.repositories import console as crepo
from hamoon.services.admin import Forbidden, NotFound
from hamoon.services.console import MaskedSubscription, Page, SubscriptionDetail, UserDetail
from hamoon.services.permissions import Permission as P
from hamoon.services.permissions import Role, has

OWNER_TG = 7947652678
NOW = datetime(2026, 11, 15, 10, 0, tzinfo=UTC)
RAW_KEYNO = "4567891234"

PERMS = {
    "users": P.USERS_VIEW, "user": P.USERS_VIEW, "user_by_telegram": P.USERS_VIEW, "user_history": P.USERS_VIEW,
    "set_user_blocked": P.USERS_MANAGE, "subscriptions": P.SUBSCRIPTIONS_VIEW,
    "find_subscription": P.SUBSCRIPTIONS_VIEW, "subscription": P.SUBSCRIPTIONS_VIEW, "requests": P.REQUESTS_VIEW,
    "stats": P.DASHBOARD_VIEW, "audit": P.AUDIT_VIEW, "status": P.DASHBOARD_VIEW, "list_admins": P.ADMINS_VIEW,
    "admin_detail": P.ADMINS_VIEW, "change_role": P.ADMINS_MANAGE, "set_status": P.ADMINS_MANAGE,
    "create_telegram_admin": P.ADMINS_MANAGE, "case_view": P.REQUESTS_VIEW,
    "reveal_keyno": P.REQUESTS_VIEW_SENSITIVE, "propose": P.REVIEW_PROPOSE,
    "pending": P.REVIEW_VIEW, "pending_view": P.REVIEW_VIEW, "resolution_detail": P.REQUESTS_VIEW_SENSITIVE,
    "decide_via_telegram": P.REVIEW_DECIDE,
}


def _admin(aid, role, tg):
    return SimpleNamespace(id=aid, public_id=uuid.UUID(int=aid), username=f"a{aid}", display_name=f"Admin {aid}",
                           role=role, status="active", telegram_id=tg, created_at=NOW)


def _user(uid=5, status="active"):
    return crepo.UserRow(uid, 1000 + uid, "Synthetic", None, status, 2, NOW, NOW, 1, 0)


def _sub():
    row = crepo.SubscriptionRow(uuid.UUID(int=77), b"x", 5, 1005, "City", "res", "listed", "verify_otp_response",
                                NOW, 9)
    return MaskedSubscription(row, "••••••1234")


class FakeBackend:
    """Stands in for AdminService + ConsoleService + ReviewService."""

    def __init__(self, admins):
        self.admins = {a.telegram_id: a for a in admins}
        self.calls: list[tuple] = []
        self.denied: list[str] = []
        users = [_user(i) for i in range(1, 21)]
        self.returns = {
            "users": lambda ctx, page=0: Page(users[page * 8:page * 8 + 8], 20, page, 3),
            "user": lambda ctx, uid: UserDetail(_user(uid), [_sub()], False),
            "user_by_telegram": lambda ctx, tg: _user(5),
            "user_history": lambda ctx, uid, page=0: Page([], 0, 0, 1),
            "set_user_blocked": lambda ctx, uid, blocked: "blocked" if blocked else "active",
            "subscriptions": lambda ctx, page=0: Page([_sub()], 1, 0, 1),
            "find_subscription": lambda ctx, raw: _sub(),
            "subscription": lambda ctx, pid: SubscriptionDetail(_sub(), []),
            "requests": lambda ctx, flt="all", page=0: Page([], 0, 0, 1),
            "stats": lambda ctx, days=7: crepo.Stats(3, 2, 0, 1, {"verified": 1}, [("2026-11-15", 1, 1, 1, 0)]),
            "audit": lambda ctx, **kw: Page([], 0, 0, 1),
            "status": lambda ctx: (crepo.SystemStatus(True, None, 0, {}, 0), []),
            "list_admins": lambda ctx: list(self.admins.values()),
            "admin_detail": lambda ctx, pid: next(a for a in self.admins.values() if a.public_id == pid),
            "change_role": lambda ctx, pid, role: None,
            "set_status": lambda ctx, pid, status: None,
            "create_telegram_admin": lambda ctx, **kw: None,
        }

    async def active_admin_for_telegram(self, telegram_id):
        return self.admins.get(telegram_id)

    def _role(self, ctx):
        return next(a.role for a in self.admins.values() if a.id == ctx.admin_id)

    def __getattr__(self, name):
        if name not in PERMS:
            raise AttributeError(name)

        async def call(ctx, *args, **kwargs):
            assert ctx.source == "admin_bot"
            if not has(self._role(ctx), PERMS[name]):
                self.denied.append(name)
                raise Forbidden(PERMS[name])
            self.calls.append((name, args, kwargs))
            fn = self.returns.get(name)
            if fn is None:
                raise NotFound("x")
            return fn(ctx, *args, **kwargs)

        return call


@dataclass
class Msg:
    text: str | None = None
    sent: list = field(default_factory=list)
    deleted: bool = False
    date: datetime = field(default_factory=lambda: datetime.now(UTC))

    def __post_init__(self):
        self.chat = SimpleNamespace(send_message=self._send)

    async def _send(self, text, reply_markup=None):
        self.sent.append((text, reply_markup))
        return Msg()

    async def reply_text(self, text, reply_markup=None):
        return await self._send(text, reply_markup)

    async def delete(self):
        self.deleted = True


class Query:
    def __init__(self, data):
        self.data = data
        self.answered = 0

    async def answer(self):
        self.answered += 1


def make(backend, *, tg=OWNER_TG, data=None, text=None, chat_data=None):
    msg = Msg(text=text)
    upd = SimpleNamespace(effective_user=SimpleNamespace(id=tg), effective_chat=SimpleNamespace(type="private", id=1),
                          effective_message=msg, callback_query=Query(data) if data is not None else None)
    ctx = SimpleNamespace(application=SimpleNamespace(bot_data={"admins": backend, "console": backend,
                                                                "review": backend, "started_at": time.time()}),
                          chat_data=chat_data if chat_data is not None else {})
    return upd, ctx, msg


async def press(backend, data, *, tg=OWNER_TG, chat_data=None):
    upd, ctx, msg = make(backend, tg=tg, data=data, chat_data=chat_data)
    await ap.on_admin_callback(upd, ctx)
    return msg, ctx.chat_data


async def type_text(backend, text, *, tg=OWNER_TG, chat_data=None):
    upd, ctx, msg = make(backend, tg=tg, text=text, chat_data=chat_data)
    handled = await ap.on_admin_text(upd, ctx)
    return handled, msg, ctx.chat_data


def cbs(markup):
    return [b.callback_data for row in markup.inline_keyboard for b in row]


def everyone():
    return FakeBackend([_admin(1, "owner", OWNER_TG), _admin(2, "admin", 222), _admin(3, "support", 333),
                        _admin(4, "viewer", 444)])


ROLE_TG = {"owner": OWNER_TG, "admin": 222, "support": 333, "viewer": 444}

# --------------------------------------------------------------------------- access


async def test_owner_sees_the_full_console():
    msg, _ = await press(everyone(), "adm:home")
    text, markup = msg.sent[0]
    assert "مالک" in text
    assert cbs(markup) == ["adm:u:l:0", "adm:s:l:0", "adm:r:f", "adm:rv:l:0", "adm:st:7", "adm:a:f", "adm:ad:l",
                           "adm:sys", "menu"]


async def test_non_admin_cannot_open_or_use_any_admin_callback():
    backend = everyone()
    for data in ("adm:home", "adm:u:l:0", "adm:u:b:5", "adm:ok:abcd", "adm:ad:nr:5:owner", "adm:sys"):
        msg, _ = await press(backend, data, tg=999)
        assert msg.sent == [(ap.T_NOT_ADMIN, None)]
    assert backend.calls == [] and backend.denied == []


async def test_non_admin_text_is_not_captured():
    handled, msg, _ = await type_text(everyone(), "hello", tg=999)
    assert handled is False and msg.sent == []


async def test_stale_admin_wait_of_a_removed_admin_is_dropped():
    handled, msg, cd = await type_text(everyone(), "123", tg=999, chat_data={"adm_wait": "user_search"})
    assert handled is True and msg.sent == [(ap.T_NOT_ADMIN, None)] and "adm_wait" not in cd


@pytest.mark.parametrize("role", ["owner", "admin", "support", "viewer"])
async def test_menu_per_role_matches_permissions(role):
    msg, _ = await press(everyone(), "adm:home", tg=ROLE_TG[role])
    shown = set(cbs(msg.sent[0][1]))
    expect = {"adm:u:l:0": P.USERS_VIEW, "adm:s:l:0": P.SUBSCRIPTIONS_VIEW, "adm:r:f": P.REQUESTS_VIEW,
              "adm:rv:l:0": P.REVIEW_VIEW,
              "adm:st:7": P.DASHBOARD_VIEW, "adm:a:f": P.AUDIT_VIEW, "adm:ad:l": P.ADMINS_VIEW,
              "adm:sys": P.DASHBOARD_VIEW}
    assert shown - {"menu"} == {d for d, perm in expect.items() if has(role, perm)}


@pytest.mark.parametrize(("role", "data"), [("viewer", "adm:u:l:0"), ("viewer", "adm:a:f"), ("viewer", "adm:ad:l"),
                                            ("support", "adm:ad:l"), ("support", "adm:u:b:5"),
                                            ("admin", "adm:ad:n"), ("admin", "adm:ad:nr:5:viewer"),
                                            ("admin", f"adm:ad:r:{uuid.UUID(int=4)}:support"),
                                            ("admin", f"adm:ad:d:{uuid.UUID(int=4)}")])
async def test_hidden_actions_are_refused_server_side(role, data):
    backend = everyone()
    msg, cd = await press(backend, data, tg=ROLE_TG[role])
    assert msg.sent[-1][0] == ap.T_FORBIDDEN
    assert "adm_confirm" not in cd and "adm_wait" not in cd


async def test_role_is_rechecked_on_every_request():
    backend = everyone()
    msg, _ = await press(backend, "adm:u:l:0", tg=222)
    assert "کاربران" in msg.sent[0][0]
    backend.admins[222].role = "viewer"  # demoted meanwhile
    msg, _ = await press(backend, "adm:u:l:0", tg=222)
    assert msg.sent[0][0] == ap.T_FORBIDDEN
    del backend.admins[222]  # disabled
    msg, _ = await press(backend, "adm:home", tg=222)
    assert msg.sent == [(ap.T_NOT_ADMIN, None)]


async def test_admin_role_cannot_add_admins_or_see_management_buttons():
    msg, _ = await press(everyone(), "adm:ad:l", tg=222)
    assert "adm:ad:n" not in cbs(msg.sent[0][1])
    msg, _ = await press(everyone(), f"adm:ad:v:{uuid.UUID(int=4)}", tg=222)
    assert not [d for d in cbs(msg.sent[0][1]) if d.startswith(("adm:ad:r:", "adm:ad:d:", "adm:ad:e:"))]


# --------------------------------------------------------------------------- confirmations


async def test_block_user_needs_confirmation_and_token_is_single_use():
    backend = everyone()
    msg, cd = await press(backend, "adm:u:b:5", tg=222)
    token = cd["adm_confirm"]["token"]
    assert cbs(msg.sent[0][1]) == [f"adm:ok:{token}", "adm:no"]
    assert not [c for c in backend.calls if c[0] == "set_user_blocked"]
    msg, cd = await press(backend, f"adm:ok:{token}", tg=222, chat_data=cd)
    assert msg.sent[0][0] == ap.T_DONE
    assert [c for c in backend.calls if c[0] == "set_user_blocked"] == [("set_user_blocked", (5, True), {})]
    msg, cd = await press(backend, f"adm:ok:{token}", tg=222, chat_data=cd)  # replay
    assert msg.sent[0][0] == ap.T_EXPIRED
    assert len([c for c in backend.calls if c[0] == "set_user_blocked"]) == 1


async def test_wrong_or_expired_token_does_nothing():
    backend = everyone()
    _, cd = await press(backend, "adm:u:ub:5")
    msg, cd = await press(backend, "adm:ok:deadbeef", chat_data=cd)
    assert msg.sent[0][0] == ap.T_EXPIRED
    _, cd = await press(backend, "adm:u:ub:5")
    cd["adm_confirm"]["until"] = time.monotonic() - 1
    msg, _ = await press(backend, f"adm:ok:{cd['adm_confirm']['token']}", chat_data=cd)
    assert msg.sent[0][0] == ap.T_EXPIRED
    assert not [c for c in backend.calls if c[0] == "set_user_blocked"]


async def test_cancel_clears_every_pending_step():
    _, cd = await press(everyone(), "adm:u:b:5")
    cd.update(adm_wait="user_search", adm_draft={"step": "ref"})
    msg, cd = await press(everyone(), "adm:no", chat_data=cd)
    assert msg.sent[0][0] == ap.T_CANCELLED and "adm:home" in cbs(msg.sent[0][1])
    assert not {"adm_wait", "adm_draft", "adm_confirm"} & set(cd)


async def test_owner_adds_admin_by_telegram_id_with_role_and_confirmation():
    backend = everyone()
    msg, cd = await press(backend, "adm:ad:n")
    assert cd["adm_wait"] == "admin_new" and cbs(msg.sent[0][1]) == ["adm:no"]
    handled, msg, cd = await type_text(backend, "not-a-number", chat_data=cd)
    assert handled and "پذیرفته نشد" in msg.sent[0][0]
    _, cd = await press(backend, "adm:ad:n", chat_data=cd)
    handled, msg, cd = await type_text(backend, "5550001", chat_data=cd)
    roles = cbs(msg.sent[0][1])
    assert roles == [f"adm:ad:nr:5550001:{r.value}" for r in Role] + ["adm:no"]
    msg, cd = await press(backend, "adm:ad:nr:5550001:support", chat_data=cd)
    assert not [c for c in backend.calls if c[0] == "create_telegram_admin"]
    await press(backend, f"adm:ok:{cd['adm_confirm']['token']}", chat_data=cd)
    assert ("create_telegram_admin", (), {"telegram_id": 5550001, "role": "support"}) in backend.calls


async def test_owner_changes_role_and_status_with_confirmation():
    backend = everyone()
    pid = str(uuid.UUID(int=4))
    msg, _ = await press(backend, f"adm:ad:v:{pid}")
    assert f"adm:ad:r:{pid}:support" in cbs(msg.sent[0][1]) and f"adm:ad:d:{pid}" in cbs(msg.sent[0][1])
    _, cd = await press(backend, f"adm:ad:r:{pid}:support")
    await press(backend, f"adm:ok:{cd['adm_confirm']['token']}", chat_data=cd)
    _, cd = await press(backend, f"adm:ad:d:{pid}")
    await press(backend, f"adm:ok:{cd['adm_confirm']['token']}", chat_data=cd)
    assert ("change_role", (uuid.UUID(pid), "support"), {}) in backend.calls
    assert ("set_status", (uuid.UUID(pid), "disabled"), {}) in backend.calls


async def test_owner_cannot_change_itself_from_the_console():
    msg, _ = await press(everyone(), f"adm:ad:v:{uuid.UUID(int=1)}")
    assert not [d for d in cbs(msg.sent[0][1]) if d.startswith(("adm:ad:r:", "adm:ad:d:"))]


# --------------------------------------------------------------------------- lists / privacy


async def test_users_pagination():
    backend = everyone()
    msg, _ = await press(backend, "adm:u:l:0")
    first = cbs(msg.sent[0][1])
    assert "adm:u:l:1" in first and not any(d == "adm:u:l:-1" for d in first) and "adm:home" in first
    assert len([d for d in first if d.startswith("adm:u:v:")]) == 8
    msg, _ = await press(backend, "adm:u:l:1")
    second = cbs(msg.sent[0][1])
    assert "adm:u:l:0" in second and "adm:u:l:2" in second
    msg, _ = await press(backend, "adm:u:l:2")
    assert "adm:u:l:3" not in cbs(msg.sent[0][1])
    msg, _ = await press(backend, "adm:u:l:garbage")  # bad page -> page 0
    assert ("users", (0,), {}) in backend.calls


async def test_subscription_search_deletes_input_and_never_echoes_the_number(caplog):
    caplog.set_level(logging.DEBUG)
    backend = everyone()
    _, cd = await press(backend, "adm:s:s")
    handled, msg, _ = await type_text(backend, RAW_KEYNO, chat_data=cd)
    assert handled and msg.deleted
    assert all(RAW_KEYNO not in text for text, _ in msg.sent)
    assert "••••••1234" in msg.sent[0][0]
    assert RAW_KEYNO not in caplog.text


@pytest.mark.parametrize("data", ["adm:u:l:0", "adm:u:v:5", "adm:u:h:5:0", "adm:s:l:0", "adm:s:v:" + str(uuid.UUID(int=77)),
                                  "adm:r:f", "adm:r:l:all:0", "adm:st:7", "adm:st:30", "adm:a:f", "adm:a:l:admin:7:0",
                                  "adm:a:t:1005:30:0", "adm:ad:l", f"adm:ad:v:{uuid.UUID(int=2)}", "adm:sys"])
async def test_every_screen_has_a_way_back_and_no_full_numbers(data):
    msg, _ = await press(everyone(), data)
    text, markup = msg.sent[-1]
    assert "adm:home" in cbs(markup)
    assert RAW_KEYNO not in text and "09" not in text.replace("2026-", "")
    assert all(len(d.encode()) <= 64 for d in cbs(markup))


async def test_unknown_or_malformed_callbacks_are_harmless():
    backend = everyone()
    for data in ("adm:zz", "adm:u:v", "adm:s:v:not-a-uuid", "adm:ad:r:x:superuser", "adm:r:l:bogus:0"):
        msg, _ = await press(backend, data)
        assert not [c for c in backend.calls if c[0] in ("set_user_blocked", "change_role", "set_status",
                                                         "create_telegram_admin")]


async def test_user_text_flow_is_untouched_without_pending_admin_input():
    """on_text delegates to the admin console only when an admin input is pending."""
    upd, ctx, _ = make(everyone(), text="hello")
    assert await ap.on_admin_text(upd, ctx) is False
    assert h.admin_panel is ap


# --------------------------------------------------------------------------- final review decision (TOTP)

from hamoon.repositories import reviews as rrepo  # noqa: E402
from hamoon.services.auth import TotpRejected  # noqa: E402
from hamoon.services.review import PendingView  # noqa: E402

RES = uuid.UUID(int=500)
GOOD_CODE = "246810"


def _resolution(proposer_id=3, state="pending"):
    return rrepo.Resolution(50, RES, 9, "not_registered_confirmed", "failed", "review_confirmed_not_registered",
                            b"x", state, proposer_id, f"Admin {proposer_id}", "admin_bot", NOW, NOW, None, None, None, 1)


def review_backend(*, proposer_id=3, totp_ready=True, decide_error=None):
    backend = everyone()
    res = _resolution(proposer_id)

    def view(ctx, pid):
        actor = next(a for a in backend.admins.values() if a.id == ctx.admin_id)
        blocker = None if has(actor.role, P.REVIEW_DECIDE) else "role"
        if blocker is None and actor.id == proposer_id:
            blocker = "own_proposal"
        return PendingView(res, uuid.UUID(int=900), "verification_unknown", "••••••1234",
                           ["karvar_support_ticket"], blocker is None, blocker, totp_ready)

    def decide(ctx, pid, *, approve, code, telegram_id):
        if decide_error:
            raise decide_error
        if code != GOOD_CODE:
            raise TotpRejected("bad_totp", counted=True)
        return "failed" if approve else None

    backend.returns.update(
        pending=lambda ctx, page=0, size=8: ([rrepo.PendingItem(RES, res.outcome, proposer_id, res.proposed_by_name,
                                                                NOW, NOW, uuid.UUID(int=900), "verification_unknown",
                                                                1)], 1),
        pending_view=view,
        resolution_detail=lambda ctx, pid: SimpleNamespace(note="synthetic note",
                                                           evidence=[("karvar_support_ticket", "T-1", "x", NOW)]),
        decide_via_telegram=decide,
    )
    return backend


async def _to_totp_prompt(backend, tg=OWNER_TG, approve=True):
    _, cd = await press(backend, f"adm:rv:{'a' if approve else 'j'}:{RES}", tg=tg)
    token = cd["adm_confirm"]["token"]
    msg, cd = await press(backend, f"adm:ok:{token}", tg=tg, chat_data=cd)
    return msg, cd


async def test_decision_queue_and_detail_for_a_decider():
    backend = review_backend()
    msg, _ = await press(backend, "adm:rv:l:0")
    assert f"adm:rv:v:{RES}" in cbs(msg.sent[0][1]) and "adm:home" in cbs(msg.sent[0][1])
    msg, _ = await press(backend, f"adm:rv:v:{RES}")
    text, markup = msg.sent[0]
    assert {f"adm:rv:a:{RES}", f"adm:rv:j:{RES}"} <= set(cbs(markup))
    assert "••••••1234" in text and "T-1" not in text  # references only via the audited reveal


async def test_full_decision_with_totp_deletes_the_code_and_never_echoes_it(caplog):
    caplog.set_level(logging.DEBUG)
    backend = review_backend()
    msg, cd = await _to_totp_prompt(backend)
    assert cd["adm_wait"] == "totp" and cbs(msg.sent[0][1]) == ["adm:no"]
    assert not [c for c in backend.calls if c[0] == "decide_via_telegram"]  # nothing decided before the code
    handled, msg, cd = await type_text(backend, GOOD_CODE, chat_data=cd)
    assert handled and msg.deleted
    call = next(c for c in backend.calls if c[0] == "decide_via_telegram")
    assert call[1] == (RES,) and call[2] == {"approve": True, "code": GOOD_CODE, "telegram_id": OWNER_TG}
    assert "✅" in msg.sent[-1][0] and "یک‌بارمصرف" in msg.sent[-1][0]
    assert all(GOOD_CODE not in t for t, _ in msg.sent) and GOOD_CODE not in caplog.text
    assert "adm_wait" not in cd and "adm_draft" not in cd


async def test_reject_path():
    backend = review_backend()
    _, cd = await _to_totp_prompt(backend, approve=False)
    _, msg, _ = await type_text(backend, GOOD_CODE, chat_data=cd)
    assert "رد شد" in msg.sent[-1][0]
    assert next(c for c in backend.calls if c[0] == "decide_via_telegram")[2]["approve"] is False


async def test_wrong_code_allows_retry_but_lock_does_not():
    backend = review_backend()
    _, cd = await _to_totp_prompt(backend)
    _, msg, cd = await type_text(backend, "000000", chat_data=cd)
    assert msg.deleted and "نادرست" in msg.sent[-1][0] and cd["adm_wait"] == "totp"
    _, msg, cd = await type_text(backend, GOOD_CODE, chat_data=cd)
    assert "✅" in msg.sent[-1][0]
    locked = review_backend(decide_error=TotpRejected("locked", counted=False))
    _, cd = await _to_totp_prompt(locked)
    _, msg, cd = await type_text(locked, GOOD_CODE, chat_data=cd)
    assert "قفل" in msg.sent[-1][0] and "adm_wait" not in cd


async def test_stale_totp_message_is_refused_and_deleted():
    backend = review_backend()
    _, cd = await _to_totp_prompt(backend)
    upd, ctx, msg = make(backend, text=GOOD_CODE, chat_data=cd)
    msg.date = datetime(2020, 1, 1, tzinfo=UTC)
    assert await ap.on_admin_text(upd, ctx)
    assert msg.deleted and "دیر رسیده" in msg.sent[-1][0]
    assert not [c for c in backend.calls if c[0] == "decide_via_telegram"]


async def test_expired_decision_draft_is_refused():
    backend = review_backend()
    _, cd = await _to_totp_prompt(backend)
    cd["adm_draft"]["until"] = time.monotonic() - 1
    _, msg, _ = await type_text(backend, GOOD_CODE, chat_data=cd)
    assert msg.sent[-1][0] == ap.T_EXPIRED
    assert not [c for c in backend.calls if c[0] == "decide_via_telegram"]


async def test_proposer_sees_no_buttons_and_is_refused_server_side():
    backend = review_backend(proposer_id=1)  # the owner proposed
    msg, _ = await press(backend, f"adm:rv:v:{RES}")
    assert not [d for d in cbs(msg.sent[0][1]) if d.startswith(("adm:rv:a:", "adm:rv:j:"))]
    assert "پیشنهاددهنده" in msg.sent[0][0]
    msg, cd = await press(backend, f"adm:rv:a:{RES}")
    assert "پیشنهاددهنده" in msg.sent[-1][0] and "adm_confirm" not in cd


@pytest.mark.parametrize("role", ["support", "viewer"])
async def test_support_and_viewer_cannot_decide(role):
    backend = review_backend()
    msg, cd = await press(backend, f"adm:rv:a:{RES}", tg=ROLE_TG[role])
    assert msg.sent[-1][0].startswith("⛔️") and "adm_confirm" not in cd
    if role == "support":
        msg, _ = await press(backend, f"adm:rv:v:{RES}", tg=ROLE_TG[role])
        assert not [d for d in cbs(msg.sent[0][1]) if d.startswith(("adm:rv:a:", "adm:rv:j:"))]


async def test_admin_role_can_decide():
    backend = review_backend(proposer_id=1)
    _, cd = await _to_totp_prompt(backend, tg=222)
    _, msg, _ = await type_text(backend, GOOD_CODE, tg=222, chat_data=cd)
    assert "✅" in msg.sent[-1][0]
    assert next(c for c in backend.calls if c[0] == "decide_via_telegram")[2]["telegram_id"] == 222


async def test_without_enrolled_totp_no_decision_starts():
    backend = review_backend(totp_ready=False)
    msg, _ = await press(backend, f"adm:rv:v:{RES}")
    assert not [d for d in cbs(msg.sent[0][1]) if d.startswith("adm:rv:a:")] and "enroll-totp" in msg.sent[0][0]
    msg, cd = await press(backend, f"adm:rv:a:{RES}")
    assert "enroll-totp" in msg.sent[-1][0] and "adm_confirm" not in cd


async def test_user_flow_button_cancels_a_pending_totp_prompt():
    backend = review_backend()
    _, cd = await _to_totp_prompt(backend)
    ap.clear_pending(SimpleNamespace(chat_data=cd))
    handled, msg, _ = await type_text(backend, GOOD_CODE, chat_data=cd)
    assert handled is False and not [c for c in backend.calls if c[0] == "decide_via_telegram"]
