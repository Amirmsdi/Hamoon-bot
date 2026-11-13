import uuid
from datetime import UTC, datetime

import pytest

from hamoon.karvar.outcomes import (
    CallRecord,
    Endpoint,
    OutcomeClass,
    SubmitBody,
    SubmitResult,
    VerifyBody,
    VerifyResult,
)
from hamoon.services import decisions as d
from hamoon.services.states import (
    HOLD_REASONS_BY_STATUS,
    TRANSITIONS,
    CloseReason,
    HoldReason,
    Status,
)


def _call(endpoint, oc, http=None, exc=None):
    return CallRecord(endpoint=endpoint, correlation_id=uuid.uuid4(), started_at=datetime.now(UTC),
                      outcome_class=oc, http_status=http, exception_class=exc)


@pytest.mark.parametrize(
    ("oc", "http", "exc", "body", "status", "reason"),
    [
        (OutcomeClass.NOT_SENT, None, "ConnectError", None, Status.FAILED, CloseReason.NOT_SENT),
        (OutcomeClass.SUCCESS, 200, None, SubmitBody.OK_WITH_MOBILE, Status.AWAITING_ACCESS_CONFIRMATION, None),
        (OutcomeClass.SUCCESS, 201, None, SubmitBody.OK_WITHOUT_MOBILE, Status.NEEDS_REVIEW,
         HoldReason.SUBMIT_SUCCESS_WITHOUT_VALID_MOBILE),
        (OutcomeClass.INVALID_RESPONSE, 200, None, SubmitBody.STATUS_NOT_TRUE, Status.NEEDS_REVIEW,
         HoldReason.SUBMIT_SUCCESS_STATUS_NOT_TRUE),
        (OutcomeClass.INVALID_RESPONSE, 200, None, SubmitBody.INVALID_BODY, Status.NEEDS_REVIEW,
         HoldReason.SUBMIT_SUCCESS_INVALID_BODY),
        (OutcomeClass.REJECTED, 400, None, None, Status.SUBMISSION_UNKNOWN, HoldReason.SUBMIT_4XX_UNCLASSIFIED),
        (OutcomeClass.REJECTED, 409, None, None, Status.SUBMISSION_UNKNOWN, HoldReason.SUBMIT_4XX_UNCLASSIFIED),
        (OutcomeClass.REJECTED, 401, None, None, Status.SUBMISSION_UNKNOWN, HoldReason.SUBMIT_401),
        (OutcomeClass.REJECTED, 502, None, None, Status.SUBMISSION_UNKNOWN, HoldReason.SUBMIT_5XX),
        (OutcomeClass.OUTCOME_UNKNOWN, None, "ReadTimeout", None, Status.SUBMISSION_UNKNOWN,
         HoldReason.SUBMIT_TIMEOUT),
        (OutcomeClass.OUTCOME_UNKNOWN, None, "ReadError", None, Status.SUBMISSION_UNKNOWN,
         HoldReason.SUBMIT_CONNECTION_LOST),
    ],
)
def test_decide_submit(oc, http, exc, body, status, reason):
    res = SubmitResult(call=_call(Endpoint.SUBMIT_KEY, oc, http, exc), body=body)
    dec = d.decide_submit(res)
    assert dec.to_status is status
    assert (dec.hold_reason or dec.close_reason) == reason
    assert (Status.SUBMITTING, dec.to_status) in TRANSITIONS
    if dec.hold_reason:
        assert dec.hold_reason in HOLD_REASONS_BY_STATUS[dec.to_status]


def test_decide_verify_success_and_unknowns():
    ok = VerifyResult(call=_call(Endpoint.VERIFY_OTP, OutcomeClass.SUCCESS, 200), body=VerifyBody.OK)
    assert d.decide_verify(ok, 0).to_status is Status.VERIFIED
    for oc, http, exc, reason in [
        (OutcomeClass.OUTCOME_UNKNOWN, None, "ReadTimeout", HoldReason.VERIFY_TIMEOUT),
        (OutcomeClass.OUTCOME_UNKNOWN, None, "RemoteProtocolError", HoldReason.VERIFY_CONNECTION_LOST),
        (OutcomeClass.REJECTED, 401, None, HoldReason.VERIFY_401),
        (OutcomeClass.REJECTED, 500, None, HoldReason.VERIFY_5XX),
        # a 3xx (redirects are not followed) is not an OTP rejection either
        (OutcomeClass.REJECTED, 302, None, HoldReason.VERIFY_4XX_UNCLASSIFIED),
    ]:
        dec = d.decide_verify(VerifyResult(call=_call(Endpoint.VERIFY_OTP, oc, http, exc)), 0)
        assert dec.to_status is Status.VERIFICATION_UNKNOWN and dec.hold_reason is reason
    bad = VerifyResult(call=_call(Endpoint.VERIFY_OTP, OutcomeClass.INVALID_RESPONSE, 200), body=VerifyBody.STATUS_NOT_TRUE)
    assert d.decide_verify(bad, 0).hold_reason is HoldReason.VERIFY_STATUS_NOT_TRUE


@pytest.mark.parametrize("http", [400, 403, 404, 409, 422, 429])
def test_verify_4xx_is_never_assumed_to_be_a_wrong_otp(http):
    # No official error schema: a 4xx is not evidence of a wrong OTP (it may even mean
    # "already active"). Always verification_unknown, never re-entry, never counted.
    rej = VerifyResult(call=_call(Endpoint.VERIFY_OTP, OutcomeClass.REJECTED, http))
    for k in (0, 1, 2):
        dec = d.decide_verify(rej, k)
        assert dec.to_status is Status.VERIFICATION_UNKNOWN
        assert dec.hold_reason is HoldReason.VERIFY_4XX_UNCLASSIFIED
        assert dec.unclassified_increment == 0


def test_verify_not_sent_returns_to_otp_without_counting():
    dec = d.decide_verify(VerifyResult(call=_call(Endpoint.VERIFY_OTP, OutcomeClass.NOT_SENT, exc="ConnectError")), 2)
    assert dec.to_status is Status.AWAITING_OTP and dec.not_sent_increment == 1 and dec.unclassified_increment == 0


def test_withdraw_and_expiry_respect_d15():
    assert d.decide_withdraw(Status.AWAITING_OTP, 0).to_status is Status.WITHDRAWN
    assert d.decide_withdraw(Status.AWAITING_OTP, 1).to_status is Status.NEEDS_REVIEW
    assert d.decide_withdraw(Status.SUBMISSION_UNKNOWN, 0) is None  # intent only
    assert d.decide_expiry(Status.AWAITING_ACCESS_CONFIRMATION, 0).to_status is Status.EXPIRED
    assert d.decide_expiry(Status.AWAITING_OTP, 2).to_status is Status.NEEDS_REVIEW
    assert d.decide_expiry(Status.WITHDRAWN, 0).to_status is Status.CANCELLED
    for review in (Status.SUBMISSION_UNKNOWN, Status.VERIFICATION_UNKNOWN, Status.NEEDS_REVIEW):
        assert d.decide_expiry(review, 0) is None  # never expire automatically


def test_stale_inflight():
    assert d.decide_stale(Status.SUBMITTING).to_status is Status.SUBMISSION_UNKNOWN
    assert d.decide_stale(Status.VERIFYING).to_status is Status.VERIFICATION_UNKNOWN
    assert d.decide_stale(Status.AWAITING_OTP) is None


def test_every_decision_is_an_allowed_transition():
    for status in Status:
        for dec in (d.decide_withdraw(status, 0), d.decide_withdraw(status, 1), d.decide_expiry(status, 0),
                    d.decide_expiry(status, 1), d.decide_stale(status)):
            if dec is not None:
                assert (status, dec.to_status) in TRANSITIONS
