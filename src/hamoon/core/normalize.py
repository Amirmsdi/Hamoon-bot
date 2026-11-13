"""Input normalization for user-supplied identifiers. Pure functions, no I/O."""

from __future__ import annotations

_DIGIT_MAP = str.maketrans(
    "۰۱۲۳۴۵۶۷۸۹٠١٢٣٤٥٦٧٨٩",  # Persian then Arabic-Indic digits
    "01234567890123456789",
)

KEYNO_MAX_LEN = 20  # provisional upper bound until the official format is known (C-7)


class InvalidInput(ValueError):
    """User input that cannot be normalized. ``code`` is safe to show/log."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def to_ascii_digits(text: str) -> str:
    return text.translate(_DIGIT_MAP)


def normalize_keyno(raw: str) -> str:
    """Subscription number: digits only, leading zeros removed (as Karvar does).

    Spaces are tolerated and removed; any other character is rejected (never
    silently stripped).
    """
    if raw is None:
        raise InvalidInput("keyno_empty")
    value = to_ascii_digits(raw).strip()
    value = "".join(value.split())  # inner whitespace from copy/paste
    if not value:
        raise InvalidInput("keyno_empty")
    if not value.isascii() or not value.isdigit():
        raise InvalidInput("keyno_not_digits")
    value = value.lstrip("0")
    if not value:
        raise InvalidInput("keyno_all_zero")
    if len(value) > KEYNO_MAX_LEN:
        raise InvalidInput("keyno_too_long")
    return value


def normalize_mobile(raw: object) -> str | None:
    """Normalize an Iranian mobile from an API response to ``09xxxxxxxxx``.

    Returns None when the value is absent or not a recognizable mobile; the
    caller treats that as "no valid mobile" (no guessing).
    """
    if not isinstance(raw, str):
        return None
    value = to_ascii_digits(raw).strip().replace(" ", "")
    if value.startswith("+98"):
        value = "0" + value[3:]
    elif value.startswith("0098"):
        value = "0" + value[4:]
    elif value.startswith("98") and len(value) == 12:
        value = "0" + value[2:]
    elif value.startswith("9") and len(value) == 10:
        value = "0" + value
    if len(value) == 11 and value.startswith("09") and value.isascii() and value.isdigit():
        return value
    return None


def normalize_otp(raw: str) -> str:
    """OTP as typed by the user. Length is not documented; accept 4..8 digits."""
    value = "".join(to_ascii_digits(raw or "").split())
    if not value.isascii() or not value.isdigit():
        raise InvalidInput("otp_not_digits")
    if not 4 <= len(value) <= 8:
        raise InvalidInput("otp_bad_length")
    return value
