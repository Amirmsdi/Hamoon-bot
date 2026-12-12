"""Karvar client against a mocked transport (respx). No network access."""

import logging

import httpx
import pytest
import respx
from pydantic import SecretStr

from hamoon.core.config import KarvarSettings
from hamoon.karvar.client import KarvarClient
from hamoon.karvar.outcomes import Category, Endpoint, OutcomeClass, SubmitBody, TransportPhase, VerifyBody

BASE = "https://karvar.example.invalid"
FAKE_USER = "fake-operator"
FAKE_PASS = "fake-password-not-real"  # noqa: S105
FAKE_TOKEN = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.c2ln"  # noqa: S105


def _settings() -> KarvarSettings:
    return KarvarSettings.model_construct(
        enabled_calls_raw="submit_key,verify_otp",  # mocked transport only (respx)
        base_url=BASE,
        username=SecretStr(FAKE_USER),
        password=SecretStr(FAKE_PASS),
        connect_timeout_s=1.0,
        read_timeout_s=1.0,
        pending_margin_s=3600,
        token_refresh_margin_s=300,
    )


LOGIN_OK = httpx.Response(200, json={"status": "success", "access_token": FAKE_TOKEN,
                                     "token_type": "Bearer", "expires_in": 3600})
SUBMIT_OK = {"status": True, "message": "ok", "details": {"name": "x", "mobile": "09000000001",
                                                          "cityName": "اردبیل", "address": "x", "usageType": "107"}}


@pytest.fixture
async def client():
    c = KarvarClient(_settings())
    yield c
    await c.aclose()


@respx.mock
async def test_submit_success_extracts_only_needed_fields(client):
    login = respx.post(f"{BASE}/api/login").mock(return_value=LOGIN_OK)
    submit = respx.post(f"{BASE}/api/submit-key").mock(return_value=httpx.Response(201, json=SUBMIT_OK))
    res = await client.submit_key("10000000001")
    assert res.call.outcome_class is OutcomeClass.SUCCESS and res.call.category is Category.SUCCESS
    assert res.body is SubmitBody.OK_WITH_MOBILE and res.mobile == "09000000001"
    assert res.city_name == "اردبیل" and res.usage_type == "107"
    assert res.call.json_top_level_keys == ["details", "message", "status"]
    assert res.call.json_unlisted_key_count == 0
    # only keyno is sent (no mobile); bearer token used
    assert submit.calls.last.request.read() == b'{"keyno":"10000000001"}'
    assert submit.calls.last.request.headers["authorization"] == f"Bearer {FAKE_TOKEN}"
    assert login.call_count == 1
    assert not hasattr(res, "name") and not hasattr(res, "address")


@respx.mock
async def test_token_reused_until_expiry(client):
    login = respx.post(f"{BASE}/api/login").mock(return_value=LOGIN_OK)
    respx.post(f"{BASE}/api/submit-key").mock(return_value=httpx.Response(200, json=SUBMIT_OK))
    await client.submit_key("1")
    await client.submit_key("2")
    assert login.call_count == 1


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        ({"status": True, "details": {"mobile": "12"}}, SubmitBody.OK_WITHOUT_MOBILE),
        ({"status": True}, SubmitBody.OK_WITHOUT_MOBILE),
        ({"status": False, "details": {"mobile": "09000000001"}}, SubmitBody.STATUS_NOT_TRUE),
        ({"status": "true"}, SubmitBody.STATUS_NOT_TRUE),
        ({"status": True, "details": "x"}, SubmitBody.INVALID_BODY),
        ([1, 2], SubmitBody.INVALID_BODY),
    ],
)
@respx.mock
async def test_submit_body_shapes(client, body, expected):
    respx.post(f"{BASE}/api/login").mock(return_value=LOGIN_OK)
    respx.post(f"{BASE}/api/submit-key").mock(return_value=httpx.Response(200, json=body))
    res = await client.submit_key("1")
    assert res.body is expected
    if expected is not SubmitBody.OK_WITHOUT_MOBILE:
        assert res.call.outcome_class is OutcomeClass.INVALID_RESPONSE


@respx.mock
async def test_non_json_2xx_is_invalid(client):
    respx.post(f"{BASE}/api/login").mock(return_value=LOGIN_OK)
    respx.post(f"{BASE}/api/submit-key").mock(
        return_value=httpx.Response(200, text="<html>ok</html>", headers={"content-type": "text/html"})
    )
    res = await client.submit_key("1")
    assert res.call.outcome_class is OutcomeClass.INVALID_RESPONSE
    assert res.call.content_type_class == "html" and res.call.json_shape is None


@pytest.mark.parametrize(("status", "category"), [(400, Category.DEFINITE_FAILURE), (404, Category.DEFINITE_FAILURE),
                                                  (401, Category.UNKNOWN), (500, Category.UNKNOWN), (503, Category.UNKNOWN)])
@respx.mock
async def test_error_statuses(client, status, category):
    respx.post(f"{BASE}/api/login").mock(return_value=LOGIN_OK)
    respx.post(f"{BASE}/api/submit-key").mock(return_value=httpx.Response(status, json={"status": False, "code": "X"}))
    res = await client.submit_key("1")
    assert res.call.outcome_class is OutcomeClass.REJECTED and res.call.http_status == status
    assert res.call.category is category and res.body is None
    assert res.call.json_unlisted_key_count == 1  # "code" counted, never stored


@respx.mock
async def test_401_invalidates_token(client):
    login = respx.post(f"{BASE}/api/login").mock(return_value=LOGIN_OK)
    respx.post(f"{BASE}/api/submit-key").mock(side_effect=[httpx.Response(401), httpx.Response(200, json=SUBMIT_OK)])
    await client.submit_key("1")
    await client.submit_key("1")  # a new call later (not an automatic retry) logs in again
    assert login.call_count == 2


@respx.mock
async def test_connect_error_is_not_sent(client):
    respx.post(f"{BASE}/api/login").mock(return_value=LOGIN_OK)
    respx.post(f"{BASE}/api/submit-key").mock(side_effect=httpx.ConnectError("refused"))
    res = await client.submit_key("1")
    assert res.call.outcome_class is OutcomeClass.NOT_SENT
    assert res.call.transport_phase is TransportPhase.NOT_SENT and res.call.exception_class == "ConnectError"


@pytest.mark.parametrize("exc", [httpx.ReadTimeout("t"), httpx.ReadError("r"), httpx.RemoteProtocolError("p"),
                                 httpx.WriteTimeout("w")])
@respx.mock
async def test_send_side_errors_are_unknown(client, exc):
    respx.post(f"{BASE}/api/login").mock(return_value=LOGIN_OK)
    route = respx.post(f"{BASE}/api/verify-otp").mock(side_effect=exc)
    res = await client.verify_otp("1", "09000000001", "48512")
    assert res.call.outcome_class is OutcomeClass.OUTCOME_UNKNOWN and res.call.category is Category.UNKNOWN
    assert route.call_count == 1  # never retried


@respx.mock
async def test_login_failure_means_business_call_not_sent(client):
    respx.post(f"{BASE}/api/login").mock(return_value=httpx.Response(401, json={"status": False}))
    submit = respx.post(f"{BASE}/api/submit-key")
    res = await client.submit_key("1")
    assert submit.call_count == 0
    assert res.call.attempted is False and res.call.outcome_class is OutcomeClass.NOT_SENT
    assert res.login_call.outcome_class is OutcomeClass.REJECTED


@respx.mock
async def test_login_without_token_is_invalid(client):
    respx.post(f"{BASE}/api/login").mock(return_value=httpx.Response(200, json={"status": "success"}))
    rec = await client.login()
    assert rec.outcome_class is OutcomeClass.INVALID_RESPONSE


@pytest.mark.parametrize(("body", "expected"), [({"status": True, "message": "ok"}, VerifyBody.OK),
                                                ({"status": False}, VerifyBody.STATUS_NOT_TRUE),
                                                ("text", VerifyBody.INVALID_BODY)])
@respx.mock
async def test_verify_shapes(client, body, expected):
    respx.post(f"{BASE}/api/login").mock(return_value=LOGIN_OK)
    route = respx.post(f"{BASE}/api/verify-otp").mock(return_value=httpx.Response(200, json=body))
    res = await client.verify_otp("10000000001", "09000000001", "48512")
    assert res.body is expected
    assert route.calls.last.request.read() == b'{"keyno":"10000000001","mobile":"09000000001","otp":"48512"}'


@respx.mock
async def test_no_secrets_in_logs(client, caplog):
    caplog.set_level(logging.DEBUG)
    respx.post(f"{BASE}/api/login").mock(return_value=LOGIN_OK)
    respx.post(f"{BASE}/api/verify-otp").mock(return_value=httpx.Response(200, json={"status": True}))
    res = await client.verify_otp("10000000001", "09000000001", "48512")
    text = caplog.text + repr(res)
    for secret in (FAKE_PASS, FAKE_TOKEN, "48512", "09000000001", "10000000001"):
        assert secret not in text


@pytest.mark.parametrize("enabled", ["", "verify_otp"])
@respx.mock
async def test_submit_key_blocked_by_interlock_sends_nothing(enabled):
    login = respx.post(f"{BASE}/api/login").mock(return_value=LOGIN_OK)
    submit = respx.post(f"{BASE}/api/submit-key").mock(return_value=httpx.Response(201, json=SUBMIT_OK))
    c = KarvarClient(_settings().model_copy(update={"enabled_calls_raw": enabled}))
    try:
        assert not c.is_enabled(Endpoint.SUBMIT_KEY)
        res = await c.submit_key("10000000001")
    finally:
        await c.aclose()
    assert not login.called and not submit.called
    assert res.call.attempted is False and res.call.outcome_class is OutcomeClass.NOT_SENT
    assert res.login_call is None


@respx.mock
async def test_verify_otp_blocked_by_interlock_sends_nothing():
    login = respx.post(f"{BASE}/api/login").mock(return_value=LOGIN_OK)
    verify = respx.post(f"{BASE}/api/verify-otp").mock(return_value=httpx.Response(200, json={"status": True}))
    c = KarvarClient(_settings().model_copy(update={"enabled_calls_raw": "submit_key"}))
    try:
        assert c.is_enabled(Endpoint.SUBMIT_KEY) and c.is_enabled(Endpoint.LOGIN)
        res = await c.verify_otp("10000000001", "09000000001", "48512")
    finally:
        await c.aclose()
    assert not login.called and not verify.called
    assert res.call.attempted is False and res.call.outcome_class is OutcomeClass.NOT_SENT


# --- token lifetime when the login response omits expires_in (real Karvar behaviour) ----------

import base64 as _b64  # noqa: E402
import json as _json  # noqa: E402
import time as _time  # noqa: E402

from hamoon.karvar import client as client_mod  # noqa: E402


def _jwt(claims: dict) -> str:
    enc = lambda d: _b64.urlsafe_b64encode(_json.dumps(d).encode()).rstrip(b"=").decode()  # noqa: E731
    return f"{enc({'alg': 'HS256', 'typ': 'JWT'})}.{enc(claims)}.c2lnbmF0dXJl"


def test_jwt_lifetime_parsing():
    now = int(_time.time())
    assert 3590 <= client_mod._jwt_lifetime_s(_jwt({"iat": now, "exp": now + 3600})) <= 3600
    assert 1790 <= client_mod._jwt_lifetime_s(_jwt({"exp": now + 1800})) <= 1800
    assert client_mod._jwt_lifetime_s(_jwt({"exp": now - 10})) is None  # already expired
    assert client_mod._jwt_lifetime_s(_jwt({"exp": now + 10**8})) == 24 * 3600  # capped
    for bad in ("opaque-token", "a.b.c", _jwt({"exp": "soon"}), _jwt({"exp": True}), "x." * 2):
        assert client_mod._jwt_lifetime_s(bad) is None


@respx.mock
async def test_token_lifetime_from_jwt_when_expires_in_missing(client, monkeypatch):
    now = int(_time.time())
    token = _jwt({"iat": now, "exp": now + 3600})
    login = respx.post(f"{BASE}/api/login").mock(
        return_value=httpx.Response(200, json={"status": "success", "access_token": token, "refresh_token": "r"}))
    respx.post(f"{BASE}/api/submit-key").mock(return_value=httpx.Response(201, json=SUBMIT_OK))
    clock = [1000.0]
    monkeypatch.setattr(client_mod.time, "monotonic", lambda: clock[0])
    await client.submit_key("1")
    clock[0] += 3000  # 50 min later: still inside 60 min - 5 min margin
    await client.submit_key("2")
    assert login.call_count == 1  # no unnecessary re-login
    clock[0] += 400  # 56.7 min: inside the refresh margin -> exactly one new login
    await client.submit_key("3")
    assert login.call_count == 2


@respx.mock
async def test_opaque_token_without_expires_in_uses_short_fallback(client, monkeypatch):
    login = respx.post(f"{BASE}/api/login").mock(
        return_value=httpx.Response(200, json={"status": "success", "access_token": "opaque-token"}))
    respx.post(f"{BASE}/api/submit-key").mock(return_value=httpx.Response(201, json=SUBMIT_OK))
    clock = [1000.0]
    monkeypatch.setattr(client_mod.time, "monotonic", lambda: clock[0])
    await client.submit_key("1")
    clock[0] += 29
    await client.submit_key("2")
    assert login.call_count == 1
    clock[0] += 2  # past 60 s - 30 s margin
    await client.submit_key("3")
    assert login.call_count == 2


@respx.mock
async def test_concurrent_calls_share_one_login(client):
    import asyncio

    login = respx.post(f"{BASE}/api/login").mock(return_value=LOGIN_OK)
    respx.post(f"{BASE}/api/submit-key").mock(return_value=httpx.Response(201, json=SUBMIT_OK))
    await asyncio.gather(*(client.submit_key(str(i)) for i in range(5)))
    assert login.call_count == 1  # the token lock prevents parallel logins


@pytest.mark.parametrize("body", [{"status": False, "code": "INVALID_OTP", "remaining_attempts": 4},
                                  {"status": False, "code": "OTP_EXPIRED"}, None])
@respx.mock
async def test_wrong_or_expired_otp_is_a_rejection_never_retried(client, body):
    respx.post(f"{BASE}/api/login").mock(return_value=LOGIN_OK)
    route = respx.post(f"{BASE}/api/verify-otp").mock(
        return_value=httpx.Response(400, json=body) if body else httpx.Response(400, text="bad"))
    res = await client.verify_otp("10000000001", "09000000001", "12345")
    assert res.call.outcome_class is OutcomeClass.REJECTED and route.call_count == 1  # sent once, no retry
    assert res.body is None  # the error body is never interpreted (no official error schema)
