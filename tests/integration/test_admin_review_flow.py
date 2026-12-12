"""Admin + two-admin review flow against a *disposable* PostgreSQL migrated to 0011.

Karvar is mocked (respx, unroutable .invalid host). Writes append-only rows, so run
only on a throwaway database with explicit approval:
    HAMOON_TEST_MIGRATED_DB=1 pytest -m integration tests/integration/test_admin_review_flow.py
"""

import base64
import os
import time
import uuid
from types import SimpleNamespace
from urllib.parse import parse_qs, urlparse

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
from hamoon.services.admin import AdminContext, AdminService, Forbidden
from hamoon.services.registration import RegistrationService, Result
from hamoon.services.review import ReviewService, expire_overdue_proposals
from hamoon.services.states import Status

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(os.environ.get("HAMOON_TEST_MIGRATED_DB") != "1",
                       reason="needs a disposable database migrated to 0010 (HAMOON_TEST_MIGRATED_DB=1)"),
]

BASE = "https://karvar.example.invalid"
PASSWORD = "synthetic-pass-" + "x7Q!"  # test-only


def _ring(name):
    return crypto.parse_key_ring(name, "1:" + base64.b64encode(os.urandom(32)).decode(), 1)


@pytest.fixture
async def env():
    engine = build_engine(load_settings(), application_name="hamoon-admin-tests")
    ks = KarvarSettings.model_construct(enabled_calls_raw="submit_key,verify_otp", base_url=BASE, username=SecretStr("u"), password=SecretStr("p"),
                                        connect_timeout_s=1.0, read_timeout_s=1.0, pending_margin_s=3600,
                                        token_refresh_margin_s=300)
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
    ns = SimpleNamespace(
        engine=engine, admins=admins, auth=auth.AuthService(engine, admin_ring),
        review=ReviewService(engine, keys, admin_ring),
        reg=RegistrationService(engine, keys, karvar, ks, "inline-1"),
        owner_ctx=AdminContext(owner.id, "web", uuid.uuid4()),
    )
    yield ns
    await karvar.aclose()
    await engine.dispose()


async def _admin(env, role):
    name = f"it_{role}_{uuid.uuid4().hex[:8]}"
    return await env.admins.create_admin(env.owner_ctx, username=name, display_name=name, role=role, password=PASSWORD)


async def _mfa_session(env, admin) -> int:
    login = await env.auth.login_password(admin.username, PASSWORD)
    assert login.token and login.needs_enrollment
    uri = await env.auth.begin_enrollment(login.token)
    secret_b32 = parse_qs(urlparse(uri).query)["secret"][0]
    secret = base64.b32decode(secret_b32 + "=" * (-len(secret_b32) % 8))
    assert await env.auth.complete_mfa(login.token, auth.totp_code(secret, int(time.time() // 30)))
    ident = await env.auth.resolve(login.token)
    assert ident.stage == "mfa"
    return ident.session_id


@respx.mock
async def _verification_unknown_request(env) -> uuid.UUID:
    respx.post(f"{BASE}/api/login").mock(return_value=httpx.Response(200, json={"access_token": "t", "expires_in": 3600}))
    respx.post(f"{BASE}/api/submit-key").mock(return_value=httpx.Response(
        200, json={"status": True, "details": {"mobile": "09000000001", "cityName": "x"}}))
    respx.post(f"{BASE}/api/verify-otp").mock(side_effect=httpx.ReadTimeout("t"))
    tg = SimpleNamespace(id=20_000_000 + uuid.uuid4().int % 10_000_000, first_name="T", last_name=None,
                         username=None, language_code="fa")
    user_id, _ = await env.reg.touch_user(tg)
    assert (await env.reg.begin_registration(user_id)).result is Result.OK  # straight to the number
    out = await env.reg.submit_keyno(user_id, str(10**10 + uuid.uuid4().int % 10**10), uuid.uuid4())
    await env.reg.confirm_access(user_id, out.request_public_id, uuid.uuid4())
    res = await env.reg.submit_otp(user_id, "12345", uuid.uuid4())
    assert res.status is Status.VERIFICATION_UNKNOWN
    return out.request_public_id


async def test_two_admin_activation_flow(env):
    request_pid = await _verification_unknown_request(env)
    support, admin = await _admin(env, "support"), await _admin(env, "admin")
    sctx = AdminContext(support.id, "admin_bot", uuid.uuid4())
    res_pid = await env.review.propose(sctx, request_pid, outcome="activation_confirmed", note="Karvar panel shows active",
                                       evidence=[("karvar_panel_record", "TEST-REF-1")])
    # the proposer cannot decide (service) — and a support can never decide
    with pytest.raises(Forbidden):
        await env.review.decide(AdminContext(support.id, "web", uuid.uuid4(), session_id=1), res_pid, approve=True)
    session_id = await _mfa_session(env, admin)
    status = await env.review.decide(AdminContext(admin.id, "web", uuid.uuid4(), session_id=session_id), res_pid,
                                     approve=True)
    assert status is Status.VERIFIED
    view = await env.review.case_view(env.owner_ctx, request_pid)
    assert view.case.status == "verified" and view.case.close_reason == "review_confirmed_activation"
    assert view.has_subscription
    detail = await env.review.resolution_detail(env.owner_ctx, res_pid)
    assert detail.note == "Karvar panel shows active" and detail.evidence[0][1] == "TEST-REF-1"


async def test_database_blocks_single_admin_shortcuts(env):
    request_pid = await _verification_unknown_request(env)
    admin = await _admin(env, "admin")
    async with env.engine.connect() as conn:
        rid = (await conn.execute(text("SELECT id FROM hamoon.registration_requests WHERE public_id = :p"),
                                  {"p": request_pid})).scalar_one()
    # leaving review without an approved resolution
    with pytest.raises(DBAPIError):
        async with env.engine.begin() as conn:
            await arepo.set_actor(conn, admin.id)
            await conn.execute(text(
                "UPDATE hamoon.registration_requests SET status = 'failed', hold_reason = NULL, "
                "close_reason = 'review_confirmed_not_registered', closed_at = now() WHERE id = :i"), {"i": rid})
    # a resolution decided by its own proposer (CHECK + trigger)
    res_pid = await env.review.propose(AdminContext(admin.id, "web", uuid.uuid4()), request_pid,
                                       outcome="not_registered_confirmed", note="n",
                                       evidence=[("karvar_support_ticket", "T-9")])
    session_id = await _mfa_session(env, admin)
    with pytest.raises(DBAPIError):
        async with env.engine.begin() as conn:
            await arepo.set_actor(conn, admin.id)
            await conn.execute(text(
                "UPDATE hamoon.review_resolutions SET state = 'approved', decided_by_admin_id = :a, "
                "decided_source = 'web', decided_session_id = :s WHERE public_id = :p"),
                {"a": admin.id, "s": session_id, "p": res_pid})
    # a second admin without an MFA session (DB check, bypassing the service)
    other = await _admin(env, "admin")
    with pytest.raises(DBAPIError):
        async with env.engine.begin() as conn:
            await arepo.set_actor(conn, other.id)
            await conn.execute(text(
                "UPDATE hamoon.review_resolutions SET state = 'approved', decided_by_admin_id = :a, "
                "decided_source = 'web', decided_session_id = :s WHERE public_id = :p"),
                {"a": other.id, "s": session_id, "p": res_pid})
    # rejection by a different admin with an MFA session works
    other_session = await _mfa_session(env, other)
    assert await env.review.decide(AdminContext(other.id, "web", uuid.uuid4(), session_id=other_session), res_pid,
                                   approve=False) is None


async def test_admin_management_rules(env):
    """Only the owner manages admins (0011): an Admin can neither add nor change admins."""
    admin, viewer = await _admin(env, "admin"), await _admin(env, "viewer")
    actx = AdminContext(admin.id, "web", uuid.uuid4())
    with pytest.raises(Forbidden):
        await env.admins.set_status(actx, admin.public_id, "disabled")  # self
    for role in ("admin", "support", "viewer"):
        with pytest.raises(Forbidden):
            await env.admins.create_admin(actx, username=f"it_x_{uuid.uuid4().hex[:6]}", display_name="x",
                                          role=role, password=PASSWORD)
    with pytest.raises(Forbidden):
        await env.admins.set_status(actx, viewer.public_id, "disabled")
    with pytest.raises(Forbidden):
        await env.admins.change_role(actx, viewer.public_id, "support")
    with pytest.raises(DBAPIError):  # same rule in the database (trigger a11_admins_owner_only)
        async with env.engine.begin() as conn:
            await arepo.set_actor(conn, admin.id)
            await arepo.update(conn, viewer.id, status="disabled")
    with pytest.raises(DBAPIError):
        async with env.engine.begin() as conn:
            await arepo.set_actor(conn, admin.id)
            await arepo.insert(conn, username=f"it_db_{uuid.uuid4().hex[:6]}", display_name="x", role="viewer")
    await env.admins.set_status(env.owner_ctx, viewer.public_id, "disabled")
    await env.admins.set_status(env.owner_ctx, viewer.public_id, "active")
    with pytest.raises(DBAPIError):  # self-disable in the database
        async with env.engine.begin() as conn:
            await arepo.set_actor(conn, admin.id)
            await arepo.update(conn, admin.id, status="disabled")


async def test_login_lockout_and_expiry_job(env):
    viewer = await _admin(env, "viewer")
    for _ in range(auth.MAX_FAILURES):
        assert (await env.auth.login_password(viewer.username, "wrong-password-123")).token is None
    assert (await env.auth.login_password(viewer.username, PASSWORD)).token is None  # locked
    result = await expire_overdue_proposals(env.engine)
    assert result is None or result["failed"] == 0


async def test_totp_enrolment_secret_is_stable_across_reloads(env):
    viewer = await _admin(env, "viewer")
    login = await env.auth.login_password(viewer.username, PASSWORD)
    first = await env.auth.begin_enrollment(login.token)
    second = await env.auth.begin_enrollment(login.token)  # page reload
    assert first and first == second
