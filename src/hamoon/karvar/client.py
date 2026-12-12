"""Karvar API client — only the endpoints documented in PDF 1.0.4.

* ``POST /api/login``, ``POST /api/submit-key`` (without ``mobile``),
  ``POST /api/verify-otp``. No refresh, resend or list endpoints.
* No automatic retry of any POST. Never logs or returns raw bodies, tokens,
  passwords or OTPs.
* Transport phase is tracked with httpcore's ``trace`` extension: a call is
  ``not_sent`` only if the exception is a connection-establishment error *and*
  no HTTP request headers were started. Everything else is ``outcome_unknown``.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import json
import logging
import time
import uuid
from datetime import UTC, datetime
from typing import Any

import httpx

from hamoon.core.config import KarvarSettings
from hamoon.core.normalize import normalize_mobile
from hamoon.karvar.outcomes import (
    ALLOWED_EXCEPTIONS,
    DOCUMENTED_TOP_LEVEL_KEYS,
    CallRecord,
    Endpoint,
    OutcomeClass,
    SubmitBody,
    SubmitResult,
    TransportPhase,
    VerifyBody,
    VerifyResult,
)

log = logging.getLogger("hamoon.karvar")

PATHS = {
    Endpoint.LOGIN: "/api/login",
    Endpoint.SUBMIT_KEY: "/api/submit-key",
    Endpoint.VERIFY_OTP: "/api/verify-otp",
}
_NOT_SENT_EXCEPTIONS = (httpx.ConnectError, httpx.ConnectTimeout, httpx.PoolTimeout)
_MAX_BODY_BYTES = 64 * 1024
_FALLBACK_TOKEN_TTL_S = 60  # only if neither expires_in nor a JWT exp claim is usable
_MAX_TOKEN_TTL_S = 24 * 3600


def _jwt_lifetime_s(token: str) -> int | None:
    """Lifetime of a JWT access token from its claims (exp - iat, else exp - now).

    The real login response omits ``expires_in`` (PDF 1.0.4 documents a 1 h JWT). The
    signature is NOT verified: the value only schedules the refresh, Karvar still
    validates the token. Never logged."""
    parts = token.split(".")
    if len(parts) != 3:
        return None
    try:
        payload = json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))
    except (ValueError, binascii.Error, UnicodeDecodeError):
        return None
    if not isinstance(payload, dict):
        return None
    exp, iat = payload.get("exp"), payload.get("iat")
    if not isinstance(exp, int | float) or isinstance(exp, bool):
        return None
    if isinstance(iat, int | float) and not isinstance(iat, bool) and iat < exp:
        lifetime = exp - iat
        remaining = exp - time.time()
        # trust exp - iat (clock-skew free) but never beyond what the local clock allows + 5 min
        lifetime = min(lifetime, remaining + 300) if remaining > 0 else min(lifetime, 300)
    else:
        lifetime = exp - time.time()
    lifetime = int(lifetime)
    return min(lifetime, _MAX_TOKEN_TTL_S) if lifetime > 0 else None
_MAX_TEXT_FIELD = 100


class LoginFailed(Exception):
    def __init__(self, call: CallRecord) -> None:
        super().__init__(f"login failed: {call.outcome_class}")
        self.call = call


def _now() -> datetime:
    return datetime.now(UTC)


def _size_bucket(n: int) -> str:
    if n == 0:
        return "0"
    if n < 1024:
        return "lt_1kb"
    if n <= 16 * 1024:
        return "1kb_to_16kb"
    return "gt_16kb"


def _content_type_class(content_type: str, body: bytes, parsed: Any) -> str:
    media = content_type.split(";", 1)[0].strip().lower()
    if not body:
        return "empty"
    if media == "application/json" or media.endswith("+json") or parsed is not _UNPARSED:
        return "json"
    if media == "text/html":
        return "html"
    if media.startswith("text/"):
        return "text"
    return "other"


_UNPARSED = object()


def _parse_json(body: bytes) -> Any:
    if not body or len(body) > _MAX_BODY_BYTES:
        return _UNPARSED
    try:
        return json.loads(body)
    except (ValueError, UnicodeDecodeError):
        return _UNPARSED


def _describe_json(rec: CallRecord, parsed: Any) -> None:
    if rec.content_type_class != "json":
        return
    if parsed is _UNPARSED:
        rec.json_shape = "invalid"
    elif isinstance(parsed, dict):
        rec.json_shape = "object"
        listed = sorted(k for k in parsed if k in DOCUMENTED_TOP_LEVEL_KEYS)
        rec.json_top_level_keys = listed
        rec.json_unlisted_key_count = min(1000, sum(1 for k in parsed if k not in DOCUMENTED_TOP_LEVEL_KEYS))
    elif isinstance(parsed, list):
        rec.json_shape = "array"
    else:
        rec.json_shape = "scalar"


def _clean_text(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    if not text or len(text) > _MAX_TEXT_FIELD:
        return None
    return text


class KarvarClient:
    def __init__(self, settings: KarvarSettings, *, transport: httpx.AsyncBaseTransport | None = None) -> None:
        self._settings = settings
        self._client = httpx.AsyncClient(
            base_url=settings.base_url.rstrip("/"),
            timeout=httpx.Timeout(
                connect=settings.connect_timeout_s,
                read=settings.read_timeout_s,
                write=settings.connect_timeout_s,
                pool=5.0,
            ),
            transport=transport or httpx.AsyncHTTPTransport(retries=0, http2=False),
            trust_env=False,
            follow_redirects=False,
            headers={"Accept": "application/json", "User-Agent": "hamoon-bot/0.1"},
        )
        self._token: str | None = None
        self._token_valid_until = 0.0
        self._token_lock = asyncio.Lock()

    async def aclose(self) -> None:
        await self._client.aclose()

    # -- low level ---------------------------------------------------------------

    async def _post(
        self, endpoint: Endpoint, payload: dict[str, Any], *, auth: bool
    ) -> tuple[CallRecord, Any]:
        rec = CallRecord(endpoint=endpoint, correlation_id=uuid.uuid4(), started_at=_now())
        headers_started = False

        async def trace(event_name: str, info: dict[str, Any]) -> None:
            nonlocal headers_started
            if event_name.startswith("http11.send_request_headers") or event_name.startswith(
                "http2.send_request_headers"
            ):
                headers_started = True

        # The correlation id stays internal (DB/Audit only): no undocumented header is sent.
        headers: dict[str, str] = {}
        if auth:
            headers["Authorization"] = f"Bearer {self._token}"
        t0 = time.monotonic()
        try:
            response = await self._client.post(
                PATHS[endpoint], json=payload, headers=headers, extensions={"trace": trace}
            )
            body = await response.aread()
        except _NOT_SENT_EXCEPTIONS as exc:
            rec.latency_ms = int((time.monotonic() - t0) * 1000)
            rec.finished_at = _now()
            rec.exception_class = type(exc).__name__
            if headers_started:
                rec.transport_phase = TransportPhase.SENT_NO_RESPONSE
                rec.outcome_class = OutcomeClass.OUTCOME_UNKNOWN
            else:
                rec.transport_phase = TransportPhase.NOT_SENT
                rec.outcome_class = OutcomeClass.NOT_SENT
            log.warning("karvar %s %s (%s)", endpoint, rec.outcome_class, rec.exception_class)
            return rec, _UNPARSED
        except httpx.HTTPError as exc:
            rec.latency_ms = int((time.monotonic() - t0) * 1000)
            rec.finished_at = _now()
            name = type(exc).__name__
            rec.exception_class = name if name in ALLOWED_EXCEPTIONS else "Other"
            rec.transport_phase = TransportPhase.SENT_NO_RESPONSE
            rec.outcome_class = OutcomeClass.OUTCOME_UNKNOWN
            log.warning("karvar %s outcome_unknown (%s)", endpoint, rec.exception_class)
            return rec, _UNPARSED

        rec.latency_ms = int((time.monotonic() - t0) * 1000)
        rec.finished_at = _now()
        rec.transport_phase = TransportPhase.RESPONSE_RECEIVED
        rec.http_status = response.status_code
        parsed = _parse_json(body)
        rec.content_type_class = _content_type_class(response.headers.get("content-type", ""), body, parsed)
        rec.body_size_bucket = _size_bucket(len(body))
        _describe_json(rec, parsed)
        if 200 <= response.status_code < 300:
            rec.outcome_class = OutcomeClass.SUCCESS  # may be downgraded by body validation
        else:
            rec.outcome_class = OutcomeClass.REJECTED
        log.info("karvar %s http=%s %sms", endpoint, rec.http_status, rec.latency_ms)
        return rec, parsed

    # -- authentication --------------------------------------------------------

    async def login(self) -> CallRecord:
        """Explicit login (also used for the stage-1 connectivity test)."""
        async with self._token_lock:
            return await self._login_locked()

    async def _login_locked(self) -> CallRecord:
        self._token = None
        rec, parsed = await self._post(
            Endpoint.LOGIN,
            {
                "username": self._settings.username.get_secret_value(),
                "password": self._settings.password.get_secret_value(),
            },
            auth=False,
        )
        if rec.outcome_class is OutcomeClass.SUCCESS:
            token = parsed.get("access_token") if isinstance(parsed, dict) else None
            if not isinstance(token, str) or not token:
                rec.outcome_class = OutcomeClass.INVALID_RESPONSE
            else:
                ttl = parsed.get("expires_in")
                if isinstance(ttl, int) and not isinstance(ttl, bool) and ttl > 0:
                    ttl_s = min(ttl, _MAX_TOKEN_TTL_S)
                else:
                    ttl_s = _jwt_lifetime_s(token) or _FALLBACK_TOKEN_TTL_S
                margin = min(self._settings.token_refresh_margin_s, ttl_s // 2)
                self._token = token
                self._token_valid_until = time.monotonic() + ttl_s - margin
        return rec

    async def _ensure_token(self) -> CallRecord | None:
        """Returns the login CallRecord if a login happened; raises LoginFailed."""
        async with self._token_lock:
            if self._token and time.monotonic() < self._token_valid_until:
                return None
            rec = await self._login_locked()
            if self._token is None:
                raise LoginFailed(rec)
            return rec

    def _invalidate_token(self) -> None:
        self._token = None
        self._token_valid_until = 0.0

    # -- business calls ----------------------------------------------------------

    def is_enabled(self, endpoint: Endpoint) -> bool:
        """Stage interlock (KARVAR_ENABLED_CALLS). Login is always allowed."""
        return endpoint is Endpoint.LOGIN or str(endpoint) in self._settings.enabled_calls

    def _skipped(self, endpoint: Endpoint) -> CallRecord:
        """A business call that was never sent (nothing written to the network)."""
        return CallRecord(
            endpoint=endpoint, correlation_id=uuid.uuid4(), started_at=_now(), finished_at=_now(), attempted=False
        )

    async def submit_key(self, keyno: str) -> SubmitResult:
        if not self.is_enabled(Endpoint.SUBMIT_KEY):
            log.warning("karvar submit_key blocked by KARVAR_ENABLED_CALLS (not sent)")
            return SubmitResult(call=self._skipped(Endpoint.SUBMIT_KEY))
        try:
            login_rec = await self._ensure_token()
        except LoginFailed as exc:
            # submit-key was never sent: provably not_sent for the registration.
            skipped = CallRecord(
                endpoint=Endpoint.SUBMIT_KEY,
                correlation_id=uuid.uuid4(),
                started_at=_now(),
                finished_at=_now(),
                attempted=False,
            )
            return SubmitResult(call=skipped, login_call=exc.call)

        rec, parsed = await self._post(Endpoint.SUBMIT_KEY, {"keyno": keyno}, auth=True)
        result = SubmitResult(call=rec, login_call=login_rec)
        if rec.http_status == 401:
            self._invalidate_token()
        if rec.outcome_class is not OutcomeClass.SUCCESS:
            return result
        if not isinstance(parsed, dict):
            rec.outcome_class = OutcomeClass.INVALID_RESPONSE
            result.body = SubmitBody.INVALID_BODY
            return result
        if parsed.get("status") is not True:
            rec.outcome_class = OutcomeClass.INVALID_RESPONSE
            result.body = SubmitBody.STATUS_NOT_TRUE
            return result
        details = parsed.get("details")
        if details is not None and not isinstance(details, dict):
            rec.outcome_class = OutcomeClass.INVALID_RESPONSE
            result.body = SubmitBody.INVALID_BODY
            return result
        details = details or {}
        mobile = normalize_mobile(details.get("mobile"))
        result.city_name = _clean_text(details.get("cityName"))
        result.usage_type = _clean_text(details.get("usageType"))
        # name / address are intentionally never read.
        if mobile is None:
            result.body = SubmitBody.OK_WITHOUT_MOBILE
        else:
            result.body = SubmitBody.OK_WITH_MOBILE
            result.mobile = mobile
        return result

    async def verify_otp(self, keyno: str, mobile: str, otp: str) -> VerifyResult:
        if not self.is_enabled(Endpoint.VERIFY_OTP):
            log.warning("karvar verify_otp blocked by KARVAR_ENABLED_CALLS (not sent)")
            return VerifyResult(call=self._skipped(Endpoint.VERIFY_OTP))
        try:
            login_rec = await self._ensure_token()
        except LoginFailed as exc:
            skipped = CallRecord(
                endpoint=Endpoint.VERIFY_OTP,
                correlation_id=uuid.uuid4(),
                started_at=_now(),
                finished_at=_now(),
                attempted=False,
            )
            return VerifyResult(call=skipped, login_call=exc.call)

        rec, parsed = await self._post(
            Endpoint.VERIFY_OTP, {"keyno": keyno, "mobile": mobile, "otp": otp}, auth=True
        )
        result = VerifyResult(call=rec, login_call=login_rec)
        if rec.http_status == 401:
            self._invalidate_token()
        if rec.outcome_class is not OutcomeClass.SUCCESS:
            return result
        if not isinstance(parsed, dict):
            rec.outcome_class = OutcomeClass.INVALID_RESPONSE
            result.body = VerifyBody.INVALID_BODY
        elif parsed.get("status") is not True:
            rec.outcome_class = OutcomeClass.INVALID_RESPONSE
            result.body = VerifyBody.STATUS_NOT_TRUE
        else:
            result.body = VerifyBody.OK
        return result
