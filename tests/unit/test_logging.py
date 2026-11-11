import logging

import pytest

from hamoon.core.logging import REDACTED, RedactingFormatter, redact

# All values below are synthetic.
FAKE_JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.c2lnbmF0dXJl"
FAKE_BOT_TOKEN = "123456789:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"


@pytest.mark.parametrize(
    ("raw", "secret"),
    [
        (f"Authorization: Bearer {FAKE_JWT}", FAKE_JWT),
        (f"token is {FAKE_JWT}", FAKE_JWT),
        (f"https://api.telegram.org/bot{FAKE_BOT_TOKEN}/getMe", FAKE_BOT_TOKEN),
        ("postgresql://hamoon:s3cr3t-pw@db:5432/hamoon", "s3cr3t-pw"),
        ('{"username": "op", "password": "hunter2"}', "hunter2"),
        ("otp=48512 accepted", "48512"),
        ("refresh_token='abc.def'", "abc.def"),
        ("mobile 09121234567 matched", "09121234567"),
        ("mobile +989121234567 matched", "9121234567"),
    ],
)
def test_redact_removes_secret(raw, secret):
    out = redact(raw)
    assert secret not in out
    assert "[REDACTED" in out


def test_redact_keeps_harmless_text():
    text = "subscription request created id=42 status=awaiting_consent"
    assert redact(text) == text


def test_formatter_redacts_args_and_tracebacks():
    formatter = RedactingFormatter("%(message)s")
    try:
        raise RuntimeError(f"connect failed for postgresql://u:topsecret@h/db {FAKE_JWT}")
    except RuntimeError:
        import sys

        record = logging.LogRecord(
            "t", logging.ERROR, __file__, 1, "login with password=%s", ("hunter2",),
            sys.exc_info(),
        )
    out = formatter.format(record)
    for secret in ("hunter2", "topsecret", FAKE_JWT):
        assert secret not in out
    assert REDACTED in out
