"""Pure mapping: Karvar call results -> request state changes. No I/O.

Rules (Revision 5/7, approved decisions):
* only a *provably* unsent call may close a request as ``failed``;
* any 4xx on submit-key is unclassified while the official error registry is
  empty -> ``submission_unknown`` (never a definite failure);
* 401 / 5xx / timeout / lost connection / malformed 2xx -> ``*_unknown`` or
  ``needs_review``; nothing is retried automatically;
* verify-otp: only a documented, valid 2xx success verifies. The official error schema is
  not available, so no 4xx is assumed to mean "wrong OTP": every non-2xx answer is
  ``verification_unknown`` (no re-entry, no retry). The K counter is therefore never
  incremented while the error schema is missing.
"""

from __future__ import annotations

from dataclasses import dataclass

from hamoon.karvar.outcomes import (
    CallRecord,
    OutcomeClass,
    SubmitBody,
    SubmitResult,
    VerifyBody,
    VerifyResult,
)
from hamoon.services.states import (
    CloseReason,
    HoldReason,
    Status,
)


@dataclass(frozen=True, slots=True)
class Decision:
    to_status: Status
    hold_reason: HoldReason | None = None
    close_reason: CloseReason | None = None
    unclassified_increment: int = 0
    not_sent_increment: int = 0


def _unknown_reason(call: CallRecord, prefix: str) -> HoldReason:
    if call.http_status == 401:
        return HoldReason(f"{prefix}_401")
    if call.http_status is not None and call.http_status >= 500:
        return HoldReason(f"{prefix}_5xx")
    if call.exception_class in ("ReadTimeout", "WriteTimeout", "PoolTimeout", "ConnectTimeout"):
        return HoldReason(f"{prefix}_timeout")
    return HoldReason(f"{prefix}_connection_lost")


def decide_submit(result: SubmitResult) -> Decision:
    call = result.call
    oc = call.outcome_class
    if oc is OutcomeClass.NOT_SENT:
        return Decision(Status.FAILED, close_reason=CloseReason.NOT_SENT)
    if oc is OutcomeClass.SUCCESS:
        if result.body is SubmitBody.OK_WITH_MOBILE:
            return Decision(Status.AWAITING_ACCESS_CONFIRMATION)
        return Decision(Status.NEEDS_REVIEW, hold_reason=HoldReason.SUBMIT_SUCCESS_WITHOUT_VALID_MOBILE)
    if oc is OutcomeClass.INVALID_RESPONSE:
        if result.body is SubmitBody.STATUS_NOT_TRUE:
            return Decision(Status.NEEDS_REVIEW, hold_reason=HoldReason.SUBMIT_SUCCESS_STATUS_NOT_TRUE)
        return Decision(Status.NEEDS_REVIEW, hold_reason=HoldReason.SUBMIT_SUCCESS_INVALID_BODY)
    if oc is OutcomeClass.REJECTED:
        if call.http_status == 401 or (call.http_status or 0) >= 500:
            return Decision(Status.SUBMISSION_UNKNOWN, hold_reason=_unknown_reason(call, "submit"))
        return Decision(Status.SUBMISSION_UNKNOWN, hold_reason=HoldReason.SUBMIT_4XX_UNCLASSIFIED)
    return Decision(Status.SUBMISSION_UNKNOWN, hold_reason=_unknown_reason(call, "submit"))


def decide_verify(result: VerifyResult, unclassified_so_far: int) -> Decision:  # K arg: unused for now
    call = result.call
    oc = call.outcome_class
    if oc is OutcomeClass.NOT_SENT:
        return Decision(Status.AWAITING_OTP, not_sent_increment=1)
    if oc is OutcomeClass.SUCCESS and result.body is VerifyBody.OK:
        return Decision(Status.VERIFIED, close_reason=CloseReason.VERIFY_SUCCEEDED)
    if oc is OutcomeClass.INVALID_RESPONSE:
        reason = (
            HoldReason.VERIFY_STATUS_NOT_TRUE
            if result.body is VerifyBody.STATUS_NOT_TRUE
            else HoldReason.VERIFY_SUCCESS_INVALID_BODY
        )
        return Decision(Status.VERIFICATION_UNKNOWN, hold_reason=reason)
    if oc is OutcomeClass.REJECTED:
        if call.http_status == 401 or (call.http_status or 0) >= 500:
            return Decision(Status.VERIFICATION_UNKNOWN, hold_reason=_unknown_reason(call, "verify"))
        # 4xx (and any other non-2xx): meaning undocumented -> never "wrong OTP" (no evidence).
        return Decision(Status.VERIFICATION_UNKNOWN, hold_reason=HoldReason.VERIFY_4XX_UNCLASSIFIED)
    return Decision(Status.VERIFICATION_UNKNOWN, hold_reason=_unknown_reason(call, "verify"))


def decide_withdraw(status: Status, unclassified: int) -> Decision | None:
    """User cancels. None = not a state change (record intent only / refuse)."""
    if status in (Status.AWAITING_ACCESS_CONFIRMATION, Status.AWAITING_OTP):
        # D-15: no assumption that a 4xx means "not activated". Unclassified rejections only
        # exist after a verify call, i.e. in awaiting_otp (the only state allowed -> needs_review).
        if status is Status.AWAITING_OTP and unclassified > 0:
            return Decision(Status.NEEDS_REVIEW, hold_reason=HoldReason.ABANDONED_AFTER_UNCLASSIFIED_REJECTION)
        return Decision(Status.WITHDRAWN)
    if status is Status.AWAITING_CONSENT:
        return Decision(Status.CANCELLED, close_reason=CloseReason.USER_CANCELLED_BEFORE_SUBMIT)
    return None


def decide_expiry(status: Status, unclassified: int) -> Decision | None:
    """Pending window elapsed (only for states with a known server-side pending)."""
    if status in (Status.AWAITING_ACCESS_CONFIRMATION, Status.AWAITING_OTP):
        if status is Status.AWAITING_OTP and unclassified > 0:  # D-15 (see decide_withdraw)
            return Decision(Status.NEEDS_REVIEW, hold_reason=HoldReason.EXPIRED_AFTER_UNCLASSIFIED_REJECTION)
        return Decision(Status.EXPIRED, close_reason=CloseReason.PENDING_WINDOW_ELAPSED)
    if status is Status.WITHDRAWN:
        return Decision(Status.CANCELLED, close_reason=CloseReason.WITHDRAWN_WINDOW_ELAPSED)
    return None  # submission_unknown / verification_unknown / needs_review never expire


def decide_stale(status: Status) -> Decision | None:
    if status is Status.SUBMITTING:
        return Decision(Status.SUBMISSION_UNKNOWN, hold_reason=HoldReason.SUBMIT_STALE_INFLIGHT)
    if status is Status.VERIFYING:
        return Decision(Status.VERIFICATION_UNKNOWN, hold_reason=HoldReason.VERIFY_STALE_INFLIGHT)
    return None
