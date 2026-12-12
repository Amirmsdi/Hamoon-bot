"""End-to-end registration flow against a *migrated* PostgreSQL with a mocked Karvar.

These tests write append-only rows, so they must only run against a disposable
test database that has been migrated with explicit approval:
    HAMOON_TEST_MIGRATED_DB=1 pytest -m integration tests/integration/test_registration_flow.py
"""

import base64
import os
import uuid
from types import SimpleNamespace

import httpx
import pytest
import respx
from pydantic import SecretStr
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from hamoon.core import crypto
from hamoon.core.config import KarvarSettings, load_settings
from hamoon.database.engine import build_engine
from hamoon.karvar.client import KarvarClient
from hamoon.services.recovery import run_recovery
from hamoon.services.registration import RegistrationService, Result
from hamoon.services.states import Status

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(os.environ.get("HAMOON_TEST_MIGRATED_DB") != "1",
                       reason="needs a disposable, migrated test database (HAMOON_TEST_MIGRATED_DB=1)"),
]

BASE = "https://karvar.example.invalid"
LOGIN_OK = httpx.Response(200, json={"access_token": "t", "expires_in": 3600})
SUBMIT_OK = httpx.Response(200, json={"status": True, "details": {"mobile": "09000000001", "cityName": "x"}})


def _ring(name: str) -> crypto.KeyRing:
    return crypto.parse_key_ring(name, "1:" + base64.b64encode(os.urandom(32)).decode(), 1)


@pytest.fixture
async def env():
    engine = build_engine(load_settings(), application_name="hamoon-flow-tests")
    ks = KarvarSettings.model_construct(enabled_calls_raw="submit_key,verify_otp", base_url=BASE, username=SecretStr("u"), password=SecretStr("p"),
                                        connect_timeout_s=1.0, read_timeout_s=1.0, pending_margin_s=3600,
                                        token_refresh_margin_s=300)
    keys = crypto.Crypto(_ring("K"), _ring("M"), _ring("H"))
    karvar = KarvarClient(ks)
    svc = RegistrationService(engine, keys, karvar, ks, "inline-1")
    tg = SimpleNamespace(id=10_000_000 + uuid.uuid4().int % 10_000_000, first_name="T", last_name=None,
                         username=None, language_code="fa")
    user_id, _ = await svc.touch_user(tg)
    yield SimpleNamespace(engine=engine, svc=svc, user_id=user_id, ks=ks)
    await karvar.aclose()
    await engine.dispose()


async def _consent(svc, user_id):
    """No consent page any more: starting shows the inline notice and waits for the number."""
    out = await svc.begin_registration(user_id)
    assert out.result is Result.OK and out.consent_text


def _keyno() -> str:
    return str(10**10 + uuid.uuid4().int % 10**10)


@respx.mock
async def test_happy_path_creates_subscription_and_purges_mobile(env):
    respx.post(f"{BASE}/api/login").mock(return_value=LOGIN_OK)
    respx.post(f"{BASE}/api/submit-key").mock(return_value=SUBMIT_OK)
    respx.post(f"{BASE}/api/verify-otp").mock(return_value=httpx.Response(200, json={"status": True}))
    await _consent(env.svc, env.user_id)
    keyno = _keyno()
    out = await env.svc.submit_keyno(env.user_id, keyno, uuid.uuid4())
    assert out.status is Status.AWAITING_ACCESS_CONFIRMATION
    assert (await env.svc.confirm_access(env.user_id, out.request_public_id, uuid.uuid4())).status is Status.AWAITING_OTP
    done = await env.svc.submit_otp(env.user_id, "48512", uuid.uuid4())
    assert done.status is Status.VERIFIED
    subs = await env.svc.my_subscriptions(env.user_id)
    assert keyno in [s[0] for s in subs]
    async with env.engine.connect() as conn:
        row = (await conn.execute(text(
            "SELECT mobile_enc, closed_at FROM hamoon.registration_requests WHERE public_id = :p"),
            {"p": out.request_public_id})).one()
        assert row.mobile_enc is None and row.closed_at is not None
        n = (await conn.execute(text(
            "SELECT count(*) FROM hamoon.audit_events a JOIN hamoon.registration_requests r ON r.id = a.request_id "
            "WHERE r.public_id = :p"), {"p": out.request_public_id})).scalar_one()
        assert n >= 6


@respx.mock
async def test_submit_timeout_is_unknown_with_review_case_and_lock(env):
    respx.post(f"{BASE}/api/login").mock(return_value=LOGIN_OK)
    submit = respx.post(f"{BASE}/api/submit-key").mock(side_effect=httpx.ReadTimeout("t"))
    await _consent(env.svc, env.user_id)
    keyno = _keyno()
    out = await env.svc.submit_keyno(env.user_id, keyno, uuid.uuid4())
    assert out.status is Status.SUBMISSION_UNKNOWN and submit.call_count == 1
    # same keyno is locked; nothing is sent again
    await _consent(env.svc, env.user_id)
    again = await env.svc.submit_keyno(env.user_id, keyno, uuid.uuid4())
    assert again.result is Result.KEYNO_LOCKED and submit.call_count == 1
    async with env.engine.connect() as conn:
        n = (await conn.execute(text(
            "SELECT count(*) FROM hamoon.review_cases c JOIN hamoon.registration_requests r ON r.id = c.request_id "
            "WHERE r.public_id = :p"), {"p": out.request_public_id})).scalar_one()
        assert n == 1


@respx.mock
async def test_verify_timeout_never_retried(env):
    respx.post(f"{BASE}/api/login").mock(return_value=LOGIN_OK)
    respx.post(f"{BASE}/api/submit-key").mock(return_value=SUBMIT_OK)
    verify = respx.post(f"{BASE}/api/verify-otp").mock(side_effect=httpx.ReadTimeout("t"))
    await _consent(env.svc, env.user_id)
    out = await env.svc.submit_keyno(env.user_id, _keyno(), uuid.uuid4())
    await env.svc.confirm_access(env.user_id, out.request_public_id, uuid.uuid4())
    res = await env.svc.submit_otp(env.user_id, "48512", uuid.uuid4())
    assert res.status is Status.VERIFICATION_UNKNOWN
    second = await env.svc.submit_otp(env.user_id, "48512", uuid.uuid4())
    assert second.result is Result.WRONG_STATE and verify.call_count == 1
    await run_recovery(env.engine, env.ks)  # recovery must not touch review states
    async with env.engine.connect() as conn:
        st = (await conn.execute(text("SELECT status FROM hamoon.registration_requests WHERE public_id = :p"),
                                 {"p": out.request_public_id})).scalar_one()
    assert st == "verification_unknown"


@respx.mock
async def test_verify_4xx_is_unknown_and_never_resent(env):
    # No official error schema: a 4xx is not treated as a wrong OTP (no re-entry, no retry).
    respx.post(f"{BASE}/api/login").mock(return_value=LOGIN_OK)
    respx.post(f"{BASE}/api/submit-key").mock(return_value=SUBMIT_OK)
    verify = respx.post(f"{BASE}/api/verify-otp").mock(return_value=httpx.Response(400, json={"status": False}))
    await _consent(env.svc, env.user_id)
    out = await env.svc.submit_keyno(env.user_id, _keyno(), uuid.uuid4())
    await env.svc.confirm_access(env.user_id, out.request_public_id, uuid.uuid4())
    r1 = await env.svc.submit_otp(env.user_id, "11111", uuid.uuid4())
    assert r1.status is Status.VERIFICATION_UNKNOWN and r1.hold_reason == "verify_4xx_unclassified"
    assert r1.remaining_attempts is None
    r2 = await env.svc.submit_otp(env.user_id, "22222", uuid.uuid4())
    assert r2.result is Result.WRONG_STATE and verify.call_count == 1


async def test_audit_is_append_only(env):
    async with env.engine.connect() as conn:
        with pytest.raises(DBAPIError):
            await conn.execute(text("UPDATE hamoon.audit_events SET severity = 'info'"))
        await conn.rollback()
        with pytest.raises(DBAPIError):
            await conn.execute(text("DELETE FROM hamoon.consents"))


@respx.mock
async def test_inline_consent_is_recorded_when_the_number_is_sent(env):
    respx.post(f"{BASE}/api/login").mock(return_value=LOGIN_OK)
    respx.post(f"{BASE}/api/submit-key").mock(return_value=SUBMIT_OK)
    begin = await env.svc.begin_registration(env.user_id)
    assert begin.result is Result.OK and "کارور" in begin.consent_text
    async with env.engine.begin() as conn:  # the prompt was shown long ago: sending is still the user's act now
        await conn.execute(text("UPDATE hamoon.user_sessions SET consent_accepted_at = now() - interval '2 hours' "
                                "WHERE user_id = :u"), {"u": env.user_id})
    out = await env.svc.submit_keyno(env.user_id, _keyno(), uuid.uuid4())
    assert out.request_public_id is not None
    async with env.engine.connect() as conn:
        row = (await conn.execute(text(
            "SELECT c.decision, t.version, t.body, c.decided_at > now() - interval '5 minutes' "
            "FROM hamoon.consents c JOIN hamoon.consent_texts t ON t.id = c.consent_text_id "
            "JOIN hamoon.registration_requests r ON r.id = c.request_id WHERE r.public_id = :p"),
            {"p": out.request_public_id})).one()
    assert row[0] == "accepted" and row[1] == "inline-1" and row[2] == begin.consent_text and row[3]


@respx.mock
async def test_number_without_starting_is_refused_without_karvar(env):
    login = respx.post(f"{BASE}/api/login").mock(return_value=LOGIN_OK)
    submit = respx.post(f"{BASE}/api/submit-key").mock(return_value=SUBMIT_OK)
    out = await env.svc.submit_keyno(env.user_id, _keyno(), uuid.uuid4())
    assert out.result is Result.CONSENT_REQUIRED
    assert not login.called and not submit.called


async def test_idle_recovery_records_nothing(env):
    async def counts():
        async with env.engine.connect() as conn:
            runs = (await conn.execute(text("SELECT count(*) FROM hamoon.worker_runs WHERE job = 'recovery'"))).scalar()
            audits = (await conn.execute(text(
                "SELECT count(*) FROM hamoon.audit_events WHERE event_type = 'system.worker_run' "
                "AND metadata ->> 'job' = 'recovery'"))).scalar()
        return runs, audits

    before = await counts()
    result = await run_recovery(env.engine, env.ks)
    after = await counts()
    recorded = 1 if result and result["checked"] else 0
    assert after == (before[0] + recorded, before[1] + recorded)
    result = await run_recovery(env.engine, env.ks)  # nothing left to do now
    assert result == {"checked": 0, "succeeded": 0, "failed": 0}
    assert await counts() == (after[0], after[1])


async def _second_user(svc):
    tg = SimpleNamespace(id=30_000_000 + uuid.uuid4().int % 10_000_000, first_name="U2", last_name=None,
                         username=None, language_code="fa")
    user_id, _ = await svc.touch_user(tg)
    return user_id


@respx.mock
async def test_duplicate_subscription_is_prevented_across_users(env):
    respx.post(f"{BASE}/api/login").mock(return_value=LOGIN_OK)
    submit = respx.post(f"{BASE}/api/submit-key").mock(return_value=SUBMIT_OK)
    verify = respx.post(f"{BASE}/api/verify-otp").mock(return_value=httpx.Response(200, json={"status": True}))
    keyno = _keyno()
    other = await _second_user(env.svc)
    # user A has an open request -> user B is refused before any Karvar call
    await _consent(env.svc, env.user_id)
    out = await env.svc.submit_keyno(env.user_id, keyno, uuid.uuid4())
    assert out.status is Status.AWAITING_ACCESS_CONFIRMATION and submit.call_count == 1
    await _consent(env.svc, other)
    assert (await env.svc.submit_keyno(other, keyno, uuid.uuid4())).result is Result.KEYNO_LOCKED
    assert submit.call_count == 1
    # A completes -> the number is owned; B is told it cannot be registered, A that it is theirs
    await env.svc.confirm_access(env.user_id, out.request_public_id, uuid.uuid4())
    assert (await env.svc.submit_otp(env.user_id, "12345", uuid.uuid4())).status is Status.VERIFIED
    assert verify.call_count == 1
    await _consent(env.svc, other)
    assert (await env.svc.submit_keyno(other, keyno, uuid.uuid4())).result is Result.OWNED_BY_OTHER
    await _consent(env.svc, env.user_id)
    assert (await env.svc.submit_keyno(env.user_id, keyno, uuid.uuid4())).result is Result.ALREADY_OWNED
    assert submit.call_count == 1
    # the stored (encrypted) number decrypts back for its owner only
    assert [k for k, _city, _ts in await env.svc.my_subscriptions(env.user_id)] == [keyno]
    assert await env.svc.my_subscriptions(other) == []
    async with env.engine.connect() as conn:
        row = (await conn.execute(text(
            "SELECT octet_length(keyno_enc), octet_length(keyno_hmac), position(convert_to(:k, 'UTF8') in keyno_enc) "
            "FROM hamoon.subscriptions WHERE owner_user_id = :u"), {"u": env.user_id, "k": keyno})).one()
    assert row == (52, 32, 0)  # AES-GCM envelope + HMAC; the plaintext number is not in the stored bytes


async def test_submit_5xx_and_401_are_unknown_and_lock_without_retry(env):
    logins = 0
    for status in (500, 401):
        # a fresh router per status: exact per-case call counts; login only when no valid token
        with respx.mock(assert_all_called=False) as router:
            login = router.post(f"{BASE}/api/login").mock(return_value=LOGIN_OK)
            route = router.post(f"{BASE}/api/submit-key").mock(return_value=httpx.Response(status))
            uid = await _second_user(env.svc)
            await _consent(env.svc, uid)
            keyno = _keyno()
            out = await env.svc.submit_keyno(uid, keyno, uuid.uuid4())
            assert out.status is Status.SUBMISSION_UNKNOWN and route.call_count == 1, status
            await _consent(env.svc, uid)  # the number stays locked; nothing is re-sent
            assert (await env.svc.submit_keyno(uid, keyno, uuid.uuid4())).result is Result.KEYNO_LOCKED
            assert route.call_count == 1, status
            logins += login.call_count
    assert logins == 1  # the token from the first login is reused (no unnecessary login)
