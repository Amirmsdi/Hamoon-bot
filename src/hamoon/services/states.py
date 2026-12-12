"""Registration request state machine — the single source of truth in Python.

Mirrors architecture Revision 7. Review states are left only through a
two-admin approved resolution (migration 0010, ``REVIEW_EXITS``). Migrations
0005/0010 contain the same sets as SQL literals;
``tests/unit/test_states_sql_sync.py`` keeps them in sync.
"""

from __future__ import annotations

from enum import StrEnum


class Status(StrEnum):
    AWAITING_CONSENT = "awaiting_consent"
    SUBMITTING = "submitting"
    AWAITING_ACCESS_CONFIRMATION = "awaiting_access_confirmation"
    AWAITING_OTP = "awaiting_otp"
    VERIFYING = "verifying"
    SUBMISSION_UNKNOWN = "submission_unknown"
    WITHDRAWN = "withdrawn"
    VERIFICATION_UNKNOWN = "verification_unknown"
    NEEDS_REVIEW = "needs_review"
    VERIFIED = "verified"
    FAILED = "failed"
    EXPIRED = "expired"
    CANCELLED = "cancelled"


INTERACTIVE = frozenset(
    {
        Status.AWAITING_CONSENT,
        Status.SUBMITTING,
        Status.AWAITING_ACCESS_CONFIRMATION,
        Status.AWAITING_OTP,
        Status.VERIFYING,
    }
)
REVIEW = frozenset({Status.SUBMISSION_UNKNOWN, Status.VERIFICATION_UNKNOWN, Status.NEEDS_REVIEW})
HOLD = REVIEW | {Status.WITHDRAWN}
TERMINAL = frozenset({Status.VERIFIED, Status.FAILED, Status.EXPIRED, Status.CANCELLED})
OPEN = INTERACTIVE | HOLD  # holds the keyno lock (U1)
MOBILE_PRESENT = frozenset(
    {Status.AWAITING_ACCESS_CONFIRMATION, Status.AWAITING_OTP, Status.VERIFYING}
)
INFLIGHT = frozenset({Status.SUBMITTING, Status.VERIFYING})

assert INTERACTIVE | HOLD | TERMINAL == set(Status)


class HoldReason(StrEnum):
    SUBMIT_4XX_UNCLASSIFIED = "submit_4xx_unclassified"
    SUBMIT_401 = "submit_401"
    SUBMIT_5XX = "submit_5xx"
    SUBMIT_TIMEOUT = "submit_timeout"
    SUBMIT_CONNECTION_LOST = "submit_connection_lost"
    SUBMIT_STALE_INFLIGHT = "submit_stale_inflight"
    SUBMIT_SUCCESS_WITHOUT_VALID_MOBILE = "submit_success_without_valid_mobile"
    SUBMIT_SUCCESS_INVALID_BODY = "submit_success_invalid_body"
    SUBMIT_SUCCESS_STATUS_NOT_TRUE = "submit_success_status_not_true"
    VERIFY_UNCLASSIFIED_LIMIT_REACHED = "verify_unclassified_limit_reached"
    ABANDONED_AFTER_UNCLASSIFIED_REJECTION = "abandoned_after_unclassified_rejection"
    EXPIRED_AFTER_UNCLASSIFIED_REJECTION = "expired_after_unclassified_rejection"
    VERIFY_4XX_UNCLASSIFIED = "verify_4xx_unclassified"
    VERIFY_401 = "verify_401"
    VERIFY_5XX = "verify_5xx"
    VERIFY_TIMEOUT = "verify_timeout"
    VERIFY_CONNECTION_LOST = "verify_connection_lost"
    VERIFY_SUCCESS_INVALID_BODY = "verify_success_invalid_body"
    VERIFY_STATUS_NOT_TRUE = "verify_status_not_true"
    VERIFY_STALE_INFLIGHT = "verify_stale_inflight"


HOLD_REASONS_BY_STATUS: dict[Status, frozenset[HoldReason]] = {
    Status.SUBMISSION_UNKNOWN: frozenset(
        {
            HoldReason.SUBMIT_4XX_UNCLASSIFIED,
            HoldReason.SUBMIT_401,
            HoldReason.SUBMIT_5XX,
            HoldReason.SUBMIT_TIMEOUT,
            HoldReason.SUBMIT_CONNECTION_LOST,
            HoldReason.SUBMIT_STALE_INFLIGHT,
        }
    ),
    Status.NEEDS_REVIEW: frozenset(
        {
            HoldReason.SUBMIT_SUCCESS_WITHOUT_VALID_MOBILE,
            HoldReason.SUBMIT_SUCCESS_INVALID_BODY,
            HoldReason.SUBMIT_SUCCESS_STATUS_NOT_TRUE,
            HoldReason.VERIFY_UNCLASSIFIED_LIMIT_REACHED,
            HoldReason.ABANDONED_AFTER_UNCLASSIFIED_REJECTION,
            HoldReason.EXPIRED_AFTER_UNCLASSIFIED_REJECTION,
        }
    ),
    Status.VERIFICATION_UNKNOWN: frozenset(
        {
            HoldReason.VERIFY_4XX_UNCLASSIFIED,
            HoldReason.VERIFY_401,
            HoldReason.VERIFY_5XX,
            HoldReason.VERIFY_TIMEOUT,
            HoldReason.VERIFY_CONNECTION_LOST,
            HoldReason.VERIFY_SUCCESS_INVALID_BODY,
            HoldReason.VERIFY_STATUS_NOT_TRUE,
            HoldReason.VERIFY_STALE_INFLIGHT,
        }
    ),
}


class CloseReason(StrEnum):
    VERIFY_SUCCEEDED = "verify_succeeded"
    NOT_SENT = "not_sent"
    PENDING_WINDOW_ELAPSED = "pending_window_elapsed"
    CONSENT_DECLINED = "consent_declined"
    USER_CANCELLED_BEFORE_SUBMIT = "user_cancelled_before_submit"
    CONSENT_INACTIVITY_TIMEOUT = "consent_inactivity_timeout"
    WITHDRAWN_WINDOW_ELAPSED = "withdrawn_window_elapsed"
    REVIEW_CONFIRMED_ACTIVATION = "review_confirmed_activation"
    REVIEW_CONFIRMED_NOT_REGISTERED = "review_confirmed_not_registered"
    REVIEW_CONFIRMED_NOT_ACTIVATED = "review_confirmed_not_activated"


CLOSE_REASONS_BY_STATUS: dict[Status, frozenset[CloseReason]] = {
    Status.VERIFIED: frozenset({CloseReason.VERIFY_SUCCEEDED, CloseReason.REVIEW_CONFIRMED_ACTIVATION}),
    Status.FAILED: frozenset({CloseReason.NOT_SENT, CloseReason.REVIEW_CONFIRMED_NOT_REGISTERED}),
    Status.EXPIRED: frozenset({CloseReason.PENDING_WINDOW_ELAPSED, CloseReason.REVIEW_CONFIRMED_NOT_ACTIVATED}),
    Status.CANCELLED: frozenset(
        {
            CloseReason.CONSENT_DECLINED,
            CloseReason.USER_CANCELLED_BEFORE_SUBMIT,
            CloseReason.CONSENT_INACTIVITY_TIMEOUT,
            CloseReason.WITHDRAWN_WINDOW_ELAPSED,
        }
    ),
}

# Allowed (from, to) pairs. Review states have no exit in v1 (U-21).
TRANSITIONS: frozenset[tuple[Status, Status]] = frozenset(
    {
        (Status.AWAITING_CONSENT, Status.SUBMITTING),
        (Status.AWAITING_CONSENT, Status.CANCELLED),
        (Status.SUBMITTING, Status.AWAITING_ACCESS_CONFIRMATION),
        (Status.SUBMITTING, Status.NEEDS_REVIEW),
        (Status.SUBMITTING, Status.FAILED),
        (Status.SUBMITTING, Status.SUBMISSION_UNKNOWN),
        (Status.AWAITING_ACCESS_CONFIRMATION, Status.AWAITING_OTP),
        (Status.AWAITING_ACCESS_CONFIRMATION, Status.WITHDRAWN),
        (Status.AWAITING_ACCESS_CONFIRMATION, Status.EXPIRED),
        (Status.AWAITING_OTP, Status.VERIFYING),
        (Status.AWAITING_OTP, Status.WITHDRAWN),
        (Status.AWAITING_OTP, Status.EXPIRED),
        (Status.AWAITING_OTP, Status.NEEDS_REVIEW),  # D-15: abandon/expire after unclassified reject
        (Status.VERIFYING, Status.VERIFIED),
        (Status.VERIFYING, Status.AWAITING_OTP),
        (Status.VERIFYING, Status.NEEDS_REVIEW),
        (Status.VERIFYING, Status.VERIFICATION_UNKNOWN),
        (Status.WITHDRAWN, Status.CANCELLED),
    }
)  # + REVIEW_EXITS (added below, after the resolution model)



class ResolutionOutcome(StrEnum):
    """Two-admin review resolution outcomes (migration 0010)."""

    ACTIVATION_CONFIRMED = "activation_confirmed"
    NOT_REGISTERED_CONFIRMED = "not_registered_confirmed"
    NOT_ACTIVATED_CONFIRMED = "not_activated_confirmed"


# outcome -> (target status, close reason)
RESOLUTION_TARGETS: dict[ResolutionOutcome, tuple[Status, CloseReason]] = {
    ResolutionOutcome.ACTIVATION_CONFIRMED: (Status.VERIFIED, CloseReason.REVIEW_CONFIRMED_ACTIVATION),
    ResolutionOutcome.NOT_REGISTERED_CONFIRMED: (Status.FAILED, CloseReason.REVIEW_CONFIRMED_NOT_REGISTERED),
    ResolutionOutcome.NOT_ACTIVATED_CONFIRMED: (Status.EXPIRED, CloseReason.REVIEW_CONFIRMED_NOT_ACTIVATED),
}
# review state -> outcomes a proposal may use (activation needs an OTP sent by this user)
OUTCOMES_BY_REVIEW_STATUS: dict[Status, frozenset[ResolutionOutcome]] = {
    Status.SUBMISSION_UNKNOWN: frozenset(
        {ResolutionOutcome.NOT_REGISTERED_CONFIRMED, ResolutionOutcome.NOT_ACTIVATED_CONFIRMED}
    ),
    Status.VERIFICATION_UNKNOWN: frozenset(ResolutionOutcome),
    Status.NEEDS_REVIEW: frozenset(ResolutionOutcome),
}
REVIEW_EXITS = frozenset(
    (src, RESOLUTION_TARGETS[o][0]) for src, outcomes in OUTCOMES_BY_REVIEW_STATUS.items() for o in outcomes
)
EVIDENCE_TYPES = ("karvar_panel_record", "karvar_official_letter", "karvar_support_ticket")
PROPOSAL_TTL_DAYS = 7
TRANSITIONS = TRANSITIONS | REVIEW_EXITS

UNCLASSIFIED_VERIFY_LIMIT = 3  # K (approved); also a DB CHECK
PENDING_WINDOW_DAYS = 3  # from PDF 1.0.4
CONSENT_INACTIVITY_MINUTES = 30  # approved: only before submit


def can_transition(src: Status, dst: Status) -> bool:
    return (src, dst) in TRANSITIONS
