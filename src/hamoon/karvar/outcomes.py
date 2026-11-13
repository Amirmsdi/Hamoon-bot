"""Outcome model for Karvar API calls. Contains only sanitized metadata."""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum


class Endpoint(StrEnum):
    LOGIN = "login"
    SUBMIT_KEY = "submit_key"
    VERIFY_OTP = "verify_otp"


class TransportPhase(StrEnum):
    NOT_SENT = "not_sent"  # provably no HTTP request byte was written
    SENT_NO_RESPONSE = "sent_no_response"
    RESPONSE_RECEIVED = "response_received"


class OutcomeClass(StrEnum):
    SUCCESS = "success"  # 2xx with a body matching the documented shape
    REJECTED = "rejected"  # non-2xx response received
    INVALID_RESPONSE = "invalid_response"  # 2xx but body not as documented
    NOT_SENT = "not_sent"
    OUTCOME_UNKNOWN = "outcome_unknown"  # sent, no (usable) answer


class Category(StrEnum):
    """Coarse category of a *call* (not of the registration)."""

    SUCCESS = "success"
    DEFINITE_FAILURE = "definite_failure"  # a 4xx answer other than 401
    NOT_SENT = "not_sent"
    UNKNOWN = "unknown"  # timeout, lost connection, 401, 5xx, malformed 2xx


ALLOWED_EXCEPTIONS = frozenset(
    {
        "ConnectError",
        "ConnectTimeout",
        "PoolTimeout",
        "ReadTimeout",
        "ReadError",
        "WriteError",
        "WriteTimeout",
        "RemoteProtocolError",
        "Other",
    }
)

# Top-level JSON keys documented in PDF 1.0.4. Anything else is only counted.
DOCUMENTED_TOP_LEVEL_KEYS = (
    "access_token",
    "details",
    "expires_in",
    "message",
    "refresh_expires_in",
    "refresh_token",
    "status",
    "token_type",
)


@dataclass(slots=True)
class CallRecord:
    """Everything persisted about one HTTP call (table karvar_api_calls)."""

    endpoint: Endpoint
    correlation_id: uuid.UUID
    started_at: datetime
    finished_at: datetime | None = None
    transport_phase: TransportPhase = TransportPhase.NOT_SENT
    outcome_class: OutcomeClass = OutcomeClass.NOT_SENT
    exception_class: str | None = None
    http_status: int | None = None
    content_type_class: str | None = None
    body_size_bucket: str | None = None
    json_shape: str | None = None
    json_top_level_keys: list[str] | None = None
    json_unlisted_key_count: int | None = None
    latency_ms: int = 0
    # False when the business call was skipped because login failed first:
    # nothing was sent, and no karvar_api_calls row is written for it.
    attempted: bool = True

    @property
    def category(self) -> Category:
        if self.outcome_class is OutcomeClass.SUCCESS:
            return Category.SUCCESS
        if self.outcome_class is OutcomeClass.NOT_SENT:
            return Category.NOT_SENT
        if (
            self.outcome_class is OutcomeClass.REJECTED
            and self.http_status is not None
            and 400 <= self.http_status < 500
            and self.http_status != 401
        ):
            return Category.DEFINITE_FAILURE
        return Category.UNKNOWN


class SubmitBody(StrEnum):
    OK_WITH_MOBILE = "ok_with_mobile"
    OK_WITHOUT_MOBILE = "ok_without_mobile"
    INVALID_BODY = "invalid_body"
    STATUS_NOT_TRUE = "status_not_true"


@dataclass(slots=True)
class SubmitResult:
    call: CallRecord
    login_call: CallRecord | None = None  # set when a (re-)login happened first
    body: SubmitBody | None = None  # only when call.outcome_class in (SUCCESS, INVALID_RESPONSE)
    mobile: str | None = field(default=None, repr=False)
    city_name: str | None = None
    usage_type: str | None = None


class VerifyBody(StrEnum):
    OK = "ok"
    INVALID_BODY = "invalid_body"
    STATUS_NOT_TRUE = "status_not_true"


@dataclass(slots=True)
class VerifyResult:
    call: CallRecord
    login_call: CallRecord | None = None
    body: VerifyBody | None = None
