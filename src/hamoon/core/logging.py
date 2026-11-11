"""Logging setup with a last-line-of-defence redaction formatter.

The primary rule is *never pass secrets or personal data to a logger*. This
formatter is the safety net: it scrubs the fully formatted line (message,
arguments and traceback) for known secret shapes before it is written.
"""

from __future__ import annotations

import logging
import re
import sys

REDACTED = "[REDACTED]"

_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    # Credentials embedded in URLs: scheme://user:password@host
    (
        re.compile(r"(\b[a-z][a-z0-9+.-]*://[^:/\s@]+:)[^@\s]+(@)", re.IGNORECASE),
        rf"\1{REDACTED}\2",
    ),
    # Authorization: Bearer <token>
    (re.compile(r"(\bBearer\s+)[A-Za-z0-9._~+/=-]+", re.IGNORECASE), rf"\1{REDACTED}"),
    # JSON Web Tokens
    (re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*"), REDACTED),
    # Telegram bot tokens: <bot id>:<35-char secret>
    # (no \b: inside URLs the token directly follows "bot")
    (re.compile(r"(?<!\d)\d{6,12}:[A-Za-z0-9_-]{30,}"), REDACTED),
    # key=value / "key": "value" for sensitive key names
    (
        re.compile(
            r"""(?ix)
            (["']?\b(?:password|passwd|pwd|secret|token|access_token|refresh_token
                      |otp|api[_-]?key|authorization)\b["']?\s*[:=]\s*)
            ("[^"]*"|'[^']*'|[^\s,;&}]+)
            """
        ),
        rf"\1{REDACTED}",
    ),
    # Iranian mobile numbers (+98 / 0098 / 98 / 0 prefixes)
    (re.compile(r"(?<!\d)(?:\+98|0098|98|0)?9\d{9}(?!\d)"), "[REDACTED_MOBILE]"),
)


def redact(text: str) -> str:
    for pattern, replacement in _PATTERNS:
        text = pattern.sub(replacement, text)
    return text


class RedactingFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        return redact(super().format(record))


# Third-party loggers that can emit URLs, headers or SQL parameters at INFO/DEBUG.
_NOISY_LOGGERS = {
    "httpx": logging.WARNING,  # logs full request URLs (Telegram API URLs contain the bot token)
    "httpcore": logging.WARNING,
    "asyncpg": logging.WARNING,
    "sqlalchemy.engine": logging.WARNING,  # parameters may contain personal data
}


def setup_logging(level: str = "INFO") -> None:
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(
        RedactingFormatter("%(asctime)s %(levelname)s %(name)s: %(message)s")
    )
    root = logging.getLogger()
    root.handlers[:] = [handler]
    root.setLevel(level)
    for name, noisy_level in _NOISY_LOGGERS.items():
        logging.getLogger(name).setLevel(noisy_level)
