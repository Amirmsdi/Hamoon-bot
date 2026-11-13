import pytest

from hamoon.audit.sanitizer import UnsafeMetadata, sanitize_metadata


def test_accepts_safe_values_and_drops_none():
    assert sanitize_metadata({"to_status": "verified", "http_status": 200, "x": None, "ok": True}) == {
        "to_status": "verified", "http_status": 200, "ok": True,
    }


@pytest.mark.parametrize(
    "meta",
    [
        {"otp": "x"},
        {"mobile": "x"},
        {"keyno": "x"},
        {"telegram_id": 1},
        {"note": "free text with spaces"},
        {"to_status": "09000000001"},  # digits-only strings are refused
        {"latency_ms": 10**9},
        {"to_status": 1.5},
        {"to_status": ["a"]},
        {"Bad-Key": "x"},
    ],
)
def test_rejects_unsafe(meta):
    with pytest.raises(UnsafeMetadata):
        sanitize_metadata(meta)
