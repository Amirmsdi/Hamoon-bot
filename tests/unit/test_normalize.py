import pytest

from hamoon.core.normalize import InvalidInput, normalize_keyno, normalize_mobile, normalize_otp


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("10000000001", "10000000001"),
        ("0012345678", "12345678"),  # leading zeros removed, as Karvar does
        ("۱۰۰۰۰۰۰۰۰۰۱", "10000000001"),  # Persian digits
        ("٢٣٠٤٦", "23046"),  # Arabic-Indic digits
        (" 1000 0000 001 ", "10000000001"),
    ],
)
def test_normalize_keyno_ok(raw, expected):
    assert normalize_keyno(raw) == expected


@pytest.mark.parametrize(
    ("raw", "code"),
    [
        ("", "keyno_empty"),
        ("   ", "keyno_empty"),
        ("12a34", "keyno_not_digits"),
        ("12-34", "keyno_not_digits"),
        ("0000", "keyno_all_zero"),
        ("1" * 21, "keyno_too_long"),
        ("１２３", "keyno_not_digits"),  # full-width digits are not silently accepted
    ],
)
def test_normalize_keyno_rejects(raw, code):
    with pytest.raises(InvalidInput) as exc:
        normalize_keyno(raw)
    assert exc.value.code == code


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("09000000001", "09000000001"),
        ("+989000000001", "09000000001"),
        ("00989000000001", "09000000001"),
        ("989000000001", "09000000001"),
        ("9000000001", "09000000001"),
        ("۰۹۰۰۰۰۰۰۰۰۱", "09000000001"),
        ("0914351363", None),
        ("08143513639", None),
        ("", None),
        (None, None),
        (9000000001, None),  # not a string: no guessing
    ],
)
def test_normalize_mobile(raw, expected):
    assert normalize_mobile(raw) == expected


def test_normalize_otp():
    assert normalize_otp(" ۴۸۵۱۲ ") == "48512"
    for bad in ("12", "123456789", "12a45", ""):
        with pytest.raises(InvalidInput):
            normalize_otp(bad)
