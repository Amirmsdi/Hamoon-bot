"""Phase-1 safety lock: with default settings nothing can reach Karvar's business endpoints."""

import socket
import uuid

import httpx
import pytest
import respx
from pydantic import SecretStr

from hamoon.core.config import KarvarSettings, load_karvar_settings
from hamoon.karvar.client import KarvarClient
from hamoon.karvar.outcomes import Endpoint, OutcomeClass
from hamoon.services.registration import RegistrationService, Result


def _defaults() -> KarvarSettings:  # what any process gets without KARVAR_ENABLED_CALLS
    return KarvarSettings.model_construct(username=SecretStr("u"), password=SecretStr("p"))


def test_default_settings_enable_no_business_call(clean_env):
    clean_env.setenv("KARVAR_USERNAME", "u")
    clean_env.setenv("KARVAR_PASSWORD", "fake-secret-xyz")
    assert load_karvar_settings().enabled_calls == frozenset()
    assert _defaults().enabled_calls == frozenset()


@respx.mock(assert_all_mocked=True)
async def test_client_with_defaults_sends_nothing():
    route = respx.route(host="karvar.artadata.ir")  # the REAL host: must never be called
    client = KarvarClient(_defaults())
    try:
        assert not client.is_enabled(Endpoint.SUBMIT_KEY) and not client.is_enabled(Endpoint.VERIFY_OTP)
        sub = await client.submit_key("10000000001")
        ver = await client.verify_otp("10000000001", "09000000001", "12345")
    finally:
        await client.aclose()
    assert not route.called
    for res in (sub, ver):
        assert res.call.attempted is False and res.call.outcome_class is OutcomeClass.NOT_SENT


async def test_service_refuses_before_touching_db_or_network():
    # engine=None: the lock is checked before any database or network access
    client = KarvarClient(_defaults())
    svc = RegistrationService(None, None, client, _defaults(), "test-internal-1")
    try:
        assert (await svc.submit_keyno(1, "10000000001", uuid.uuid4())).result is Result.STAGE_DISABLED
        assert (await svc.submit_otp(1, "12345", uuid.uuid4())).result is Result.STAGE_DISABLED
    finally:
        await client.aclose()


def test_tests_cannot_resolve_the_real_karvar_host():
    with pytest.raises(OSError):
        socket.getaddrinfo("karvar.artadata.ir", 443)
    with pytest.raises(OSError):
        socket.getaddrinfo("KARVAR.ARTADATA.IR.", 443)


def test_only_the_user_bot_and_smoke_tool_build_a_karvar_client():
    from pathlib import Path

    src = Path(__file__).resolve().parents[2] / "src" / "hamoon"
    users = sorted(str(p.relative_to(src)) for p in src.rglob("*.py")
                   if "KarvarClient(" in p.read_text(encoding="utf-8") and p.name != "client.py")
    # worker / web / admin bot must never construct a Karvar client
    assert users == ["bot/app.py", "karvar/smoke.py"], users
    assert httpx  # imported for respx route typing
