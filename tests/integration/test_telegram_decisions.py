"""Final review decisions from Telegram with TOTP step-up (migration 0012) against a
*disposable* PostgreSQL. Synthetic admins/users only; Karvar mocked (respx, .invalid host).
    HAMOON_TEST_MIGRATED_DB=1 pytest -m integration tests/integration/test_telegram_decisions.py
"""

import asyncio
import base64
import os
import time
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
from hamoon.repositories import admins as arepo
from hamoon.services import auth
from hamoon.services import review as review_mod
from hamoon.services.admin import AdminContext, AdminService, Forbidden, Invalid
from hamoon.services.registration import RegistrationService, Result
from hamoon.services.review import ReviewService
from hamoon.services.states import Status

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(os.environ.get("HAMOON_TEST_MIGRATED_DB") != "1",
                       reason="needs a disposable database migrated to 0012 (HAMOON_TEST_MIGRATED_DB=1)"),
]

BASE = "https://karvar.example.invalid"
PASSWORD = "synthetic-pass-" + "x7Q!"  # test-only


def _ring(name):
    return crypto.parse_key_ring(name, "1:" + base64.b64encode(os.urandom(32)).decode(), 1)


def _tg() -> int:
    return 9_100_000_000 + uuid.uuid4().int % 800_000_000


def _step() -> int:
    return int(time.time() // 30)


@pytest.fixture
async def env():
    engine = build_engine(load_settings(), application_name="hamoon-telegram-decision-tests")
    ks = KarvarSettings.model_construct(enabled_calls_raw="submit_key,verify_otp", base_url=BASE,
                                        username=SecretStr("u"), password=SecretStr("p"), connect_timeout_s=1.0,
                                        read_timeout_s=1.0, pending_margin_s=3600, token_refresh_margin_s=300)
    keys = crypto.Crypto(_ring("K"), _ring("M"), _ring("H"))
    admin_ring = _ring("A")
    karvar = KarvarClient(ks)
    admins = AdminService(engine)
    async with engine.begin() as conn:
        owner = await arepo.by_username(conn, "it_owner")
        empty = await arepo.count(conn) == 0
    if owner is None:
        if not empty:
            pytest.skip("database already has admins from another source")
        owner = await admins.bootstrap_owner("it_owner", "IT Owner", PASSWORD)
    ns = SimpleNamespace(engine=engine, admins=admins, auth=auth.AuthService(engine, admin_ring), ring=admin_ring,
                         review=ReviewService(engine, keys, admin_ring),
                         reg=RegistrationService(engine, keys, karvar, ks, "inline-1"),
                         octx=AdminContext(owner.id, "admin_bot", uuid.uuid4()), owner=owner)
    yield ns
    await karvar.aclose()
    await engine.dispose()


async def _tg_admin(env, role):
    tg = _tg()
    admin = await env.admins.create_telegram_admin(env.octx, telegram_id=tg, role=role)
    return admin


async def _enrol(env, admin) -> bytes:
    """CLI path; confirmed with the previous step, so the current/next step are usable."""
    b32, uri = await env.auth.cli_totp_begin(admin.username)
    again, _ = await env.auth.cli_totp_begin(admin.username)
    assert again == b32 and uri.startswith("otpauth://")  # pending secret is stable
    secret = base64.b32decode(b32 + "=" * (-len(b32) % 8))
    assert not await env.auth.cli_totp_confirm(admin.username, "000000")
    assert await env.auth.cli_totp_confirm(admin.username, auth.totp_code(secret, _step() - 1))
    return secret


@respx.mock
async def _review_request(env) -> uuid.UUID:
    respx.post(f"{BASE}/api/login").mock(return_value=httpx.Response(200, json={"access_token": "t", "expires_in": 3600}))
    respx.post(f"{BASE}/api/submit-key").mock(return_value=httpx.Response(
        200, json={"status": True, "details": {"mobile": "09000000001", "cityName": "x"}}))
    respx.post(f"{BASE}/api/verify-otp").mock(side_effect=httpx.ReadTimeout("t"))
    tg = SimpleNamespace(id=_tg(), first_name="T", last_name=None, username=None, language_code="fa")
    user_id, _ = await env.reg.touch_user(tg)
    assert (await env.reg.begin_registration(user_id)).result is Result.OK  # straight to the number
    out = await env.reg.submit_keyno(user_id, str(10**10 + uuid.uuid4().int % 10**10), uuid.uuid4())
    await env.reg.confirm_access(user_id, out.request_public_id, uuid.uuid4())
    assert (await env.reg.submit_otp(user_id, "12345", uuid.uuid4())).status is Status.VERIFICATION_UNKNOWN
    return out.request_public_id


async def _proposal(env, proposer, outcome="activation_confirmed") -> uuid.UUID:
    request = await _review_request(env)
    return await env.review.propose(AdminContext(proposer.id, "admin_bot", uuid.uuid4()), request, outcome=outcome,
                                    note="synthetic note", evidence=[("karvar_support_ticket", "T-TEST-1")])


def _bctx(admin):
    return AdminContext(admin.id, "admin_bot", uuid.uuid4())


async def _creds(env, admin):
    async with env.engine.connect() as conn:
        return await arepo.credentials(conn, admin.id)


async def _bot_sessions(env, admin):
    async with env.engine.connect() as conn:
        return (await conn.execute(text(
            "SELECT id, channel, telegram_id, stage, mfa_totp_step, revoke_reason FROM hamoon.admin_sessions "
            "WHERE admin_id = :a AND channel = 'admin_bot' ORDER BY id"), {"a": admin.id})).all()


async def _state(env, res_pid):
    async with env.engine.connect() as conn:
        return (await conn.execute(text(
            "SELECT state, decided_source, decided_session_id FROM hamoon.review_resolutions WHERE public_id = :p"),
            {"p": res_pid})).one()


# --------------------------------------------------------------------------- happy path


async def test_second_admin_approves_from_telegram_with_totp(env):
    proposer, decider = await _tg_admin(env, "admin"), await _tg_admin(env, "admin")
    secret = await _enrol(env, decider)
    res = await _proposal(env, proposer)
    status = await env.review.decide_via_telegram(_bctx(decider), res, approve=True,
                                                  code=auth.totp_code(secret, _step()), telegram_id=decider.telegram_id)
    assert status is Status.VERIFIED
    state, source, session_id = await _state(env, res)
    assert (state, source) == ("approved", "admin_bot")
    sessions = await _bot_sessions(env, decider)
    assert [(s.id, s.channel, s.telegram_id, s.stage, s.revoke_reason) for s in sessions] == [
        (session_id, "admin_bot", decider.telegram_id, "mfa", "single_use")]
    assert sessions[0].mfa_totp_step == (await _creds(env, decider)).totp_last_step
    async with env.engine.connect() as conn:
        n = (await conn.execute(text(
            "SELECT count(*) FROM hamoon.audit_events WHERE subject_admin_id = :a AND event_type = 'auth.login_succeeded' "
            "AND source = 'admin_bot' AND metadata ->> 'auth_channel' = 'admin_bot'"), {"a": decider.id})).scalar_one()
    assert n == 1


async def test_reject_from_telegram(env):
    proposer, decider = await _tg_admin(env, "admin"), await _tg_admin(env, "owner")
    secret = await _enrol(env, decider)
    res = await _proposal(env, proposer, "not_registered_confirmed")
    assert await env.review.decide_via_telegram(_bctx(decider), res, approve=False,
                                                code=auth.totp_code(secret, _step()),
                                                telegram_id=decider.telegram_id) is None
    assert (await _state(env, res))[:2] == ("rejected", "admin_bot")


# --------------------------------------------------------------------------- TOTP rules


async def test_reused_and_expired_codes_are_refused_and_counted(env):
    proposer, decider = await _tg_admin(env, "admin"), await _tg_admin(env, "admin")
    secret = await _enrol(env, decider)
    res1, res2 = await _proposal(env, proposer), await _proposal(env, proposer)
    code = auth.totp_code(secret, _step())
    await env.review.decide_via_telegram(_bctx(decider), res1, approve=False, code=code,
                                         telegram_id=decider.telegram_id)
    with pytest.raises(auth.TotpRejected) as replay:
        await env.review.decide_via_telegram(_bctx(decider), res2, approve=False, code=code,
                                             telegram_id=decider.telegram_id)
    assert replay.value.reason == "bad_totp"
    with pytest.raises(auth.TotpRejected):  # far outside the +-1 step window
        await env.review.decide_via_telegram(_bctx(decider), res2, approve=False,
                                             code=auth.totp_code(secret, _step() - 4),
                                             telegram_id=decider.telegram_id)
    assert (await _creds(env, decider)).failed_attempts == 2
    assert (await _state(env, res2))[0] == "pending"


async def test_concurrent_use_of_one_code_decides_only_once(env):
    proposer, decider = await _tg_admin(env, "admin"), await _tg_admin(env, "admin")
    secret = await _enrol(env, decider)
    res1, res2 = await _proposal(env, proposer), await _proposal(env, proposer)
    code = auth.totp_code(secret, _step())
    outcomes = await asyncio.gather(
        *(env.review.decide_via_telegram(_bctx(decider), r, approve=False, code=code, telegram_id=decider.telegram_id)
          for r in (res1, res2)), return_exceptions=True)
    assert sum(1 for o in outcomes if o is None) == 1
    assert sum(1 for o in outcomes if isinstance(o, auth.TotpRejected)) == 1
    states = sorted([(await _state(env, res1))[0], (await _state(env, res2))[0]])
    assert states == ["pending", "rejected"]


async def test_five_wrong_codes_lock_even_a_valid_code(env):
    proposer, decider = await _tg_admin(env, "admin"), await _tg_admin(env, "admin")
    secret = await _enrol(env, decider)
    res = await _proposal(env, proposer)
    env.review._limiter = auth.SlidingWindowLimiter(100, 60.0)  # isolate the persistent lockout
    reasons = []
    for _ in range(auth.MAX_FAILURES):
        with pytest.raises(auth.TotpRejected) as exc:
            await env.review.decide_via_telegram(_bctx(decider), res, approve=True, code="000000",
                                                 telegram_id=decider.telegram_id)
        reasons.append(exc.value.reason)
    assert reasons[-1] == "locked" and set(reasons[:-1]) == {"bad_totp"}
    with pytest.raises(auth.TotpRejected) as exc:
        await env.review.decide_via_telegram(_bctx(decider), res, approve=True, code=auth.totp_code(secret, _step()),
                                             telegram_id=decider.telegram_id)
    assert exc.value.reason == "locked" and (await _state(env, res))[0] == "pending"


async def test_rate_limit(env):
    proposer, decider = await _tg_admin(env, "admin"), await _tg_admin(env, "admin")
    await _enrol(env, decider)
    res = await _proposal(env, proposer)
    env.review._limiter = auth.SlidingWindowLimiter(2, 60.0)
    for _ in range(2):
        with pytest.raises(auth.TotpRejected):
            await env.review.decide_via_telegram(_bctx(decider), res, approve=True, code="000000",
                                                 telegram_id=decider.telegram_id)
    with pytest.raises(auth.TotpRejected) as exc:
        await env.review.decide_via_telegram(_bctx(decider), res, approve=True, code="000000",
                                             telegram_id=decider.telegram_id)
    assert exc.value.reason == "rate_limited"
    assert (await _creds(env, decider)).failed_attempts == 2  # rate-limited attempts are not verified at all


# --------------------------------------------------------------------------- review rules kept


async def test_proposer_support_and_foreign_telegram_cannot_decide_and_nothing_is_consumed(env):
    proposer, support = await _tg_admin(env, "admin"), await _tg_admin(env, "support")
    decider = await _tg_admin(env, "admin")
    psecret, ssecret, dsecret = await _enrol(env, proposer), await _enrol(env, support), await _enrol(env, decider)
    res = await _proposal(env, proposer)
    before = (await _creds(env, proposer)).totp_last_step
    with pytest.raises(Forbidden):  # proposer, valid code
        await env.review.decide_via_telegram(_bctx(proposer), res, approve=True,
                                             code=auth.totp_code(psecret, _step()), telegram_id=proposer.telegram_id)
    assert (await _creds(env, proposer)).totp_last_step == before  # rolled back: step not consumed
    with pytest.raises(Forbidden):  # support has no review.decide
        await env.review.decide_via_telegram(_bctx(support), res, approve=True,
                                             code=auth.totp_code(ssecret, _step()), telegram_id=support.telegram_id)
    with pytest.raises(Forbidden):  # another Telegram account
        await env.review.decide_via_telegram(_bctx(decider), res, approve=True,
                                             code=auth.totp_code(dsecret, _step()), telegram_id=proposer.telegram_id)
    assert (await _state(env, res))[0] == "pending"
    assert await _bot_sessions(env, proposer) == [] and await _bot_sessions(env, decider) == []


async def test_failure_in_the_middle_of_the_transaction_leaves_nothing(env, monkeypatch):
    proposer, decider = await _tg_admin(env, "admin"), await _tg_admin(env, "admin")
    secret = await _enrol(env, decider)
    res = await _proposal(env, proposer)
    before = await _creds(env, decider)

    async def boom(*args, **kwargs):
        raise RuntimeError("injected failure after session + decision row")

    monkeypatch.setattr(review_mod.store, "update_request", boom)
    with pytest.raises(RuntimeError):
        await env.review.decide_via_telegram(_bctx(decider), res, approve=True, code=auth.totp_code(secret, _step()),
                                             telegram_id=decider.telegram_id)
    after = await _creds(env, decider)
    assert (after.totp_last_step, after.failed_attempts) == (before.totp_last_step, before.failed_attempts)
    assert (await _state(env, res))[0] == "pending"
    assert await _bot_sessions(env, decider) == []
    monkeypatch.undo()  # the same code still works: nothing was consumed
    assert await env.review.decide_via_telegram(_bctx(decider), res, approve=True,
                                                code=auth.totp_code(secret, _step()),
                                                telegram_id=decider.telegram_id) is Status.VERIFIED


# --------------------------------------------------------------------------- database rules (bypassing services)


async def _expect_db_error(env, fn):
    with pytest.raises(DBAPIError):
        async with env.engine.begin() as conn:
            await fn(conn)


async def test_database_enforces_bot_session_rules(env):
    proposer, decider = await _tg_admin(env, "admin"), await _tg_admin(env, "admin")
    await _enrol(env, decider)
    res = await _proposal(env, proposer)
    tok = lambda: auth.token_hash(uuid.uuid4().hex)  # noqa: E731
    exp = auth._now() + auth.BOT_SESSION_TTL

    async def wrong_telegram(conn):
        await arepo.insert_bot_session(conn, decider.id, proposer.telegram_id, tok(), exp)

    async def too_long(conn):
        await arepo.insert_bot_session(conn, decider.id, decider.telegram_id, tok(), auth._now() + auth.SESSION_TTL)

    async def mfa_without_consumed_step(conn):
        sid = await arepo.insert_bot_session(conn, decider.id, decider.telegram_id, tok(), exp)
        await arepo.mark_bot_session_mfa(conn, sid, 1)

    async def never_revoked(conn):
        sid = await arepo.insert_bot_session(conn, decider.id, decider.telegram_id, tok(), exp)
        step = (await arepo.credentials(conn, decider.id)).totp_last_step
        await conn.execute(text("UPDATE hamoon.admin_credentials SET totp_last_step = totp_last_step + 1 "
                                "WHERE admin_id = :a"), {"a": decider.id})
        await arepo.mark_bot_session_mfa(conn, sid, step + 1)

    async def channel_change(conn):
        sid = await arepo.insert_bot_session(conn, decider.id, decider.telegram_id, tok(), exp)
        await conn.execute(text("UPDATE hamoon.admin_sessions SET stage = 'mfa', mfa_at = now(), channel = 'web', "
                                "telegram_id = NULL WHERE id = :i"), {"i": sid})

    async def web_session_as_bot_decision(conn):
        sid = await arepo.insert_session(conn, decider.id, tok(), auth._now() + auth.SESSION_TTL)
        await arepo.mark_session_mfa(conn, sid)
        await arepo.set_actor(conn, decider.id)
        await conn.execute(text("UPDATE hamoon.review_resolutions SET state = 'rejected', decided_by_admin_id = :a, "
                                "decided_source = 'admin_bot', decided_session_id = :s WHERE public_id = :p"),
                           {"a": decider.id, "s": sid, "p": res})

    for fn in (wrong_telegram, too_long, mfa_without_consumed_step, never_revoked, channel_change,
               web_session_as_bot_decision):
        await _expect_db_error(env, fn)
    assert (await _state(env, res))[0] == "pending"


async def test_telegram_only_admins_have_no_password_login(env):
    tg_admin = await _tg_admin(env, "viewer")
    await _enrol(env, tg_admin)
    creds = await _creds(env, tg_admin)
    assert creds.password_hash is None and creds.totp_confirmed_at is not None
    assert (await env.auth.login_password(tg_admin.username, PASSWORD)).token is None
    with pytest.raises(Invalid):  # service refuses
        await env.admins.set_password_cli(tg_admin.username, PASSWORD)

    async def enable_password(conn):
        await arepo.update_credentials(conn, tg_admin.id, password_hash=auth.hash_password(PASSWORD))

    async def null_password_without_telegram(conn):
        await arepo.set_actor(conn, env.owner.id)
        other = await arepo.insert(conn, username=f"it_np_{uuid.uuid4().hex[:6]}", display_name="x", role="viewer")
        await arepo.insert_credentials(conn, other.id, None)

    await _expect_db_error(env, enable_password)
    await _expect_db_error(env, null_password_without_telegram)


async def test_totp_reset_is_explicit_and_audited(env):
    admin = await _tg_admin(env, "admin")
    first = await _enrol(env, admin)
    with pytest.raises(auth.TotpEnrolmentError):
        await env.auth.cli_totp_begin(admin.username)
    b32, _ = await env.auth.cli_totp_begin(admin.username, reset=True)
    assert base64.b32decode(b32 + "=" * (-len(b32) % 8)) != first
    creds = await _creds(env, admin)
    assert creds.totp_confirmed_at is None and creds.totp_last_step is None
    async with env.engine.connect() as conn:
        n = (await conn.execute(text("SELECT count(*) FROM hamoon.audit_events WHERE event_type = 'auth.totp_reset' "
                                     "AND subject_admin_id = :a AND source = 'cli'"), {"a": admin.id})).scalar_one()
    assert n == 1
