"""Application-side metadata sanitizer (defence in depth; the DB re-validates).

Only scalar values with safe shapes pass: enum-like tokens, small ints, bools.
Forbidden key names and anything that looks like free text are rejected
loudly (a programming error), never silently stored.
"""

from __future__ import annotations

import re

FORBIDDEN_KEYS = frozenset(
    {
        "code", "error_code", "observed_code", "code_unregistered", "otp", "password", "token",
        "access_token", "refresh_token", "authorization", "mobile", "phone", "keyno",
        "telegram_id", "name", "address", "message", "body",
    }
)
_KEY_RE = re.compile(r"^[a-z][a-z0-9_]{0,31}$")
_TOKEN_RE = re.compile(r"^[a-z0-9_.:-]{1,64}$")
_MAX_ABS_INT = 10_000_000
_MAX_KEYS = 16


class UnsafeMetadata(ValueError):
    pass


def sanitize_metadata(metadata: dict) -> dict:
    if len(metadata) > _MAX_KEYS:
        raise UnsafeMetadata("too many metadata keys")
    clean: dict = {}
    for key, value in metadata.items():
        if value is None:
            continue  # absent rather than null
        if not isinstance(key, str) or not _KEY_RE.match(key) or key in FORBIDDEN_KEYS:
            raise UnsafeMetadata(f"metadata key not allowed: {key!r}")
        if isinstance(value, bool):
            clean[key] = value
        elif isinstance(value, int):
            if abs(value) > _MAX_ABS_INT:
                raise UnsafeMetadata(f"metadata int out of range for {key}")
            clean[key] = value
        elif isinstance(value, str):
            if not _TOKEN_RE.match(value) or value.isdigit():
                raise UnsafeMetadata(f"metadata value for {key} is not an enum token")
            clean[key] = value
        else:
            raise UnsafeMetadata(f"metadata value type not allowed for {key}")
    return clean
