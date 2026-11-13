"""Bot handlers and callbacks with fake Telegram objects and a fake service.

No network, no database: every service call is recorded and returns a scripted
Outcome, so these tests pin the UI contract (text + keyboard) for each path.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from types import SimpleNamespace

import pytest
from telegram.ext import ApplicationHandlerStop

from hamoon.bot import handlers as h
from hamoon.bot import keyboards as kb
from hamoon.bot import texts as t
from hamoon.repositories.store import Session
from hamoon.services.registration import Outcome, Result
from hamoon.services.states import Status

ALLOWED = 1000000001
PID = uuid.UUID("12345678-1234-5678-1234-567812345678")


# --------------------------------------------------------------------------- fakes
@dataclass
class Sent:
    text: str
    markup: object | None


@dataclass
class FakeMessage:
    text: str | None = None
    sent: list[Sent] = field(default_factory=list)
    deleted: bool = False
    fail_delete: bool = False

    def __post_init__(self) -> None:
        self.chat = SimpleNamespace(send_message=self._send)

    async def _send(self, text, reply_markup=None):
        self.sent.append(Sent(text, reply_markup))
        return FakeMessage()

    async def reply_text(self, text, reply_markup=None):
        return await self._send(text, reply_markup)

    async def delete(self):
        if self.fail_delete:
            raise RuntimeError("cannot delete")
        self.deleted = True


class FakeQuery:
    def __init__(self, data: str, message: FakeMessage) -> None:
        self.data = data
        self.message = message
        self.answered = 0

    async def answer(self):
        self.answered += 1


def make_update(*, user_id=ALLOWED, text=None, data=None, chat_type="private"):
    msg = FakeMessage(text=text)
    query = FakeQuery(data, msg) if data is not None else None
    upd = SimpleNamespace(
        effective_user=SimpleNamespace(id=user_id) if user_id is not None else None,
        effective_chat=SimpleNamespace(type=chat_type, id=1),
        effective_message=msg,
        callback_query=query,
    )
    return upd, msg


class FakeService:
    def __init__(self) -> None:
        self.calls: list[tuple] = []
        self.next: Outcome = Outcome(Result.OK)
        self.state = "idle"
        self.subs: list = []
        self.held: list = []
        self.created = False

    async def touch_user(self, tg_user):
        self.calls.append(("touch_user", tg_user.id))
        return 42, self.created

    async def record_start(self, user_id, *, first_time, cid):
        self.calls.append(("record_start", user_id, first_time))

    async def current(self, user_id):
        return Session(user_id, self.state, None, None, None), None, self.held

    async def my_subscriptions(self, user_id):
        return self.subs

    def __getattr__(self, name):
        async def call(*args, **kwargs):
            self.calls.append((name, *args))
            return self.next

        return call


def make_context(svc: FakeService, *, gated=True):
    denied = []

    async def audit_denied():
        denied.append(1)

    ctx = SimpleNamespace(
        application=SimpleNamespace(
            bot_data={"service": svc, "allowed_ids": frozenset({ALLOWED}), "audit_denied": audit_denied}
        ),
        chat_data={},
        bot=SimpleNamespace(),
        error=None,
    )
    if gated:
        ctx.chat_data.update(user_id=42, cid=uuid.uuid4())
    ctx.denied = denied
    return ctx


def callbacks(markup) -> list[str]:
    return [b.callback_data for row in markup.inline_keyboard for b in row]


# --------------------------------------------------------------------------- gate
async def test_gate_rejects_unlisted_user_and_stops():
    svc = FakeService()
    ctx = make_context(svc, gated=False)
    upd, msg = make_update(user_id=111)
    with pytest.raises(ApplicationHandlerStop):
        await h.gate(upd, ctx)
    assert msg.sent == [Sent(t.NOT_ALLOWED, None)]
    assert ctx.denied == [1]
    assert svc.calls == []  # no user row for strangers
    assert "user_id" not in ctx.chat_data


async def test_gate_rejects_silently_outside_private_chat():
    svc = FakeService()
    ctx = make_context(svc, gated=False)
    upd, msg = make_update(user_id=111, chat_type="group")
    with pytest.raises(ApplicationHandlerStop):
        await h.gate(upd, ctx)
    assert msg.sent == []


async def test_gate_rejects_update_without_user():
    ctx = make_context(FakeService(), gated=False)
    upd, _ = make_update(user_id=None)
    with pytest.raises(ApplicationHandlerStop):
        await h.gate(upd, ctx)


@pytest.mark.parametrize("created", [True, False])
async def test_gate_allows_listed_user(created):
    svc = FakeService()
    svc.created = created
    ctx = make_context(svc, gated=False)
    upd, _ = make_update()
    await h.gate(upd, ctx)
    assert ctx.chat_data["user_id"] == 42
    assert ctx.chat_data["first_contact"] is created
    assert isinstance(ctx.chat_data["cid"], uuid.UUID)


# --------------------------------------------------------------------------- /start /help
@pytest.mark.parametrize(("first", "text"), [(True, t.WELCOME_NEW), (False, t.WELCOME_BACK)])
async def test_start_new_vs_returning(first, text):
    svc = FakeService()
    ctx = make_context(svc)
    ctx.chat_data["first_contact"] = first
    upd, msg = make_update(text="/start")
    await h.start(upd, ctx)
    assert msg.sent[0].text == text
    assert callbacks(msg.sent[0].markup) == [kb.REGISTER, kb.MY_SUBS, kb.HELP]
    assert ("record_start", 42, first) in svc.calls
    assert "first_contact" not in ctx.chat_data  # consumed once


async def test_help_command():
    ctx = make_context(FakeService())
    upd, msg = make_update(text="/help")
    await h.help_cmd(upd, ctx)
    assert msg.sent[0].text == t.HELP
    assert callbacks(msg.sent[0].markup) == [kb.MENU]


# --------------------------------------------------------------------------- callbacks
async def _cb(data, svc=None):
    svc = svc or FakeService()
    ctx = make_context(svc)
    upd, msg = make_update(data=data)
    await h.on_callback(upd, ctx)
    assert upd.callback_query.answered == 1  # every callback is answered exactly once
    return svc, msg


async def test_cb_menu():
    _, msg = await _cb(kb.MENU)
    assert msg.sent[0].text == t.WELCOME_BACK
    assert callbacks(msg.sent[0].markup) == [kb.REGISTER, kb.MY_SUBS, kb.HELP]


async def test_cb_help():
    _, msg = await _cb(kb.HELP)
    assert msg.sent[0].text == t.HELP


async def test_cb_register_shows_consent():
    svc = FakeService()
    svc.next = Outcome(Result.CONSENT_REQUIRED, consent_text="CONSENT-BODY")
    _, msg = await _cb(kb.REGISTER, svc)
    assert msg.sent[0].text == "CONSENT-BODY"
    assert callbacks(msg.sent[0].markup) == [kb.CONSENT_YES, kb.CONSENT_NO]


async def test_cb_register_while_in_progress_offers_cancel():
    svc = FakeService()
    svc.next = Outcome(Result.ALREADY_IN_PROGRESS)
    _, msg = await _cb(kb.REGISTER, svc)
    assert msg.sent[0].text == t.ALREADY_IN_PROGRESS
    assert callbacks(msg.sent[0].markup) == [kb.CANCEL, kb.MENU]


async def test_cb_register_consent_unavailable():
    svc = FakeService()
    svc.next = Outcome(Result.CONSENT_UNAVAILABLE)
    _, msg = await _cb(kb.REGISTER, svc)
    assert msg.sent[0].text == t.CONSENT_UNAVAILABLE


async def test_cb_consent_yes_asks_keyno():
    svc, msg = await _cb(kb.CONSENT_YES)
    assert svc.calls[0][:3] == ("consent_decision", 42, True)
    assert msg.sent[0].text == t.ASK_KEYNO
    assert callbacks(msg.sent[0].markup) == [kb.CANCEL]


async def test_cb_consent_no():
    svc, msg = await _cb(kb.CONSENT_NO)
    assert svc.calls[0][:3] == ("consent_decision", 42, False)
    assert msg.sent[0].text == t.CONSENT_DECLINED


async def test_cb_consent_in_wrong_state():
    svc = FakeService()
    svc.next = Outcome(Result.WRONG_STATE)
    _, msg = await _cb(kb.CONSENT_YES, svc)
    assert msg.sent[0].text == t.WRONG_STATE


async def test_cb_access_yes_passes_public_id():
    svc = FakeService()
    svc.next = Outcome(Result.OK, status=Status.AWAITING_OTP)
    _, msg = await _cb(kb.ACCESS_YES + str(PID), svc)
    assert svc.calls[0][:3] == ("confirm_access", 42, PID)
    assert msg.sent[0].text == t.ASK_OTP


async def test_cb_access_yes_with_garbage_id_uses_nil_uuid():
    svc, _ = await _cb(kb.ACCESS_YES + "not-a-uuid")
    assert svc.calls[0][2] == uuid.UUID(int=0)


async def test_cb_access_no():
    svc, msg = await _cb(kb.ACCESS_NO + str(PID))
    assert svc.calls == []
    assert msg.sent[0].text == t.ACCESS_NO
    assert callbacks(msg.sent[0].markup) == [kb.CANCEL]


async def test_cb_cancel_local():
    svc, msg = await _cb(kb.CANCEL)
    assert svc.calls[0][:2] == ("withdraw", 42)
    assert msg.sent[0].text == t.CANCELLED_LOCAL


async def test_cb_cancel_after_submit_is_withdrawal():
    svc = FakeService()
    svc.next = Outcome(Result.OK, status=Status.WITHDRAWN)
    _, msg = await _cb(kb.CANCEL, svc)
    assert msg.sent[0].text == t.WITHDRAWN


async def test_cb_unknown_data_only_answers():
    _, msg = await _cb("something-else")
    assert msg.sent == []


async def test_cb_my_subscriptions_empty():
    _, msg = await _cb(kb.MY_SUBS)
    assert msg.sent[0].text == t.NO_SUBSCRIPTIONS


async def test_cb_my_subscriptions_lists_own_and_held():
    svc = FakeService()
    svc.subs = [("1234567", "تهران", None), ("89", None, None)]
    svc.held = [SimpleNamespace(status="submission_unknown")]
    _, msg = await _cb(kb.MY_SUBS, svc)
    body = msg.sent[0].text
    assert body.startswith(t.SUBSCRIPTIONS_HEADER)
    assert "1. 1234567 — تهران" in body and "2. 89" in body
    assert t.PENDING_HEADER in body
    assert t.STATUS_LABELS["submission_unknown"] in body


# --------------------------------------------------------------------------- text input
async def _text(state, raw, outcome, *, fail_delete=False):
    svc = FakeService()
    svc.state = state
    svc.next = outcome
    ctx = make_context(svc)
    upd, msg = make_update(text=raw)
    msg.fail_delete = fail_delete
    await h.on_text(upd, ctx)
    return svc, msg


async def test_text_idle_shows_menu():
    svc, msg = await _text("idle", "hello", Outcome(Result.OK))
    assert msg.sent[0].text == t.WELCOME_BACK
    assert not any(c[0] == "submit_keyno" for c in svc.calls)


async def test_text_keyno_to_access_question():
    out = Outcome(Result.OK, status=Status.AWAITING_ACCESS_CONFIRMATION, request_public_id=PID)
    svc, msg = await _text("awaiting_keyno", "1234567", out)
    assert svc.calls[-1][:3] == ("submit_keyno", 42, "1234567")
    assert [s.text for s in msg.sent] == [t.SUBMITTING, t.ACCESS_QUESTION]
    assert callbacks(msg.sent[1].markup) == [kb.ACCESS_YES + str(PID), kb.ACCESS_NO + str(PID)]
    assert not msg.deleted  # keyno message is not deleted, only OTPs are


async def test_text_invalid_keyno_keeps_cancel():
    _, msg = await _text("awaiting_keyno", "abc", Outcome(Result.INVALID_INPUT, detail="keyno_format"))
    assert msg.sent[-1].text == t.INVALID_KEYNO
    assert callbacks(msg.sent[-1].markup) == [kb.CANCEL]


@pytest.mark.parametrize(
    ("status", "text"),
    [
        (Status.FAILED, t.FAILED_NOT_SENT),
        (Status.SUBMISSION_UNKNOWN, t.SUBMISSION_UNKNOWN),
        (Status.NEEDS_REVIEW, t.NEEDS_REVIEW),
    ],
)
async def test_text_keyno_outcomes(status, text):
    _, msg = await _text("awaiting_keyno", "1234567", Outcome(Result.OK, status=status))
    assert msg.sent[-1].text == text
    assert callbacks(msg.sent[-1].markup) == [kb.MENU]


@pytest.mark.parametrize(
    ("result", "text"),
    [
        (Result.ALREADY_OWNED, t.ALREADY_OWNED),
        (Result.OWNED_BY_OTHER, t.OWNED_BY_OTHER),
        (Result.KEYNO_LOCKED, t.KEYNO_LOCKED),
        (Result.BUSY, t.BUSY),
    ],
)
async def test_text_keyno_rejections(result, text):
    _, msg = await _text("awaiting_keyno", "1234567", Outcome(result))
    assert msg.sent[-1].text == text


async def test_text_otp_is_deleted_and_verified():
    svc, msg = await _text("awaiting_otp", "12345", Outcome(Result.OK, status=Status.VERIFIED))
    assert msg.deleted
    assert svc.calls[-1][:3] == ("submit_otp", 42, "12345")
    assert [s.text for s in msg.sent] == [t.VERIFYING, t.VERIFIED]


async def test_text_otp_delete_failure_is_tolerated():
    _, msg = await _text("awaiting_otp", "12345", Outcome(Result.OK, status=Status.VERIFIED), fail_delete=True)
    assert msg.sent[-1].text == t.VERIFIED


async def test_text_otp_rejected_shows_remaining():
    out = Outcome(Result.OK, status=Status.AWAITING_OTP, remaining_attempts=2)
    _, msg = await _text("awaiting_otp", "11111", out)
    assert msg.sent[-1].text == t.OTP_REJECTED.format(remaining=2)
    assert callbacks(msg.sent[-1].markup) == [kb.CANCEL]


async def test_text_otp_not_sent_message():
    out = Outcome(Result.OK, status=Status.AWAITING_OTP, detail="not_sent")
    _, msg = await _text("awaiting_otp", "11111", out)
    assert msg.sent[-1].text == t.OTP_NOT_SENT


async def test_text_invalid_otp():
    _, msg = await _text("awaiting_otp", "ab", Outcome(Result.INVALID_INPUT, detail="otp_format"))
    assert msg.sent[-1].text == t.INVALID_OTP
    assert callbacks(msg.sent[-1].markup) == [kb.CANCEL]


async def test_text_verification_unknown():
    _, msg = await _text("awaiting_otp", "11111", Outcome(Result.OK, status=Status.VERIFICATION_UNKNOWN))
    assert msg.sent[-1].text == t.VERIFICATION_UNKNOWN


# --------------------------------------------------------------------------- errors / static contract
async def test_on_error_logs_type_only(caplog):
    sent = []

    async def send_message(chat_id, text):
        sent.append(text)

    ctx = SimpleNamespace(error=ValueError("SECRET-1234567"), bot=SimpleNamespace(send_message=send_message))
    from telegram import Update  # noqa: PLC0415

    upd = Update(update_id=1)
    await h.on_error(upd, ctx)  # no effective_chat: nothing sent, no crash
    assert "SECRET-1234567" not in caplog.text
    assert "ValueError" in caplog.text
    assert sent == []


def test_every_keyboard_callback_is_handled_and_short():
    boards = [kb.main_menu(), kb.consent(), kb.cancel_only(), kb.cancel_or_menu(), kb.back_to_menu(),
              kb.access_question(PID)]
    known = {kb.REGISTER, kb.MY_SUBS, kb.HELP, kb.MENU, kb.CONSENT_YES, kb.CONSENT_NO, kb.CANCEL}
    for board in boards:
        for data in callbacks(board):
            assert len(data.encode()) <= 64  # Telegram limit
            assert data in known or data.startswith((kb.ACCESS_YES, kb.ACCESS_NO))


def test_otp_rejected_template_formats():
    assert "2" in t.OTP_REJECTED.format(remaining=2)


# --- live-test additions --------------------------------------------------------------


def test_register_button_label():
    assert t.BTN_REGISTER == "➕ افزودن اشتراک"
    assert kb.main_menu().inline_keyboard[0][0].callback_data == kb.REGISTER


def test_render_stage_disabled_keeps_cancel():
    text, markup = h._render(Outcome(Result.STAGE_DISABLED))
    assert text == t.STAGE_DISABLED
    assert [b.callback_data for row in markup.inline_keyboard for b in row] == [kb.CANCEL]


def test_render_submit_4xx_and_verify_4xx_messages():
    text, _ = h._render(Outcome(Result.OK, status=Status.SUBMISSION_UNKNOWN, hold_reason="submit_4xx_unclassified"))
    assert text == t.SUBMIT_REJECTED
    text, _ = h._render(Outcome(Result.OK, status=Status.SUBMISSION_UNKNOWN, hold_reason="submit_timeout"))
    assert text == t.SUBMISSION_UNKNOWN
    text, markup = h._render(
        Outcome(Result.OK, status=Status.VERIFICATION_UNKNOWN, hold_reason="verify_4xx_unclassified")
    )
    assert text == t.VERIFY_REJECTED
    assert [b.callback_data for row in markup.inline_keyboard for b in row] == [kb.MENU]  # no OTP re-entry
    text, _ = h._render(Outcome(Result.OK, status=Status.VERIFICATION_UNKNOWN, hold_reason="verify_timeout"))
    assert text == t.VERIFICATION_UNKNOWN
