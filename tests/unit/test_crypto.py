import base64
import os
import uuid

import pytest

from hamoon.core import crypto


def _ring_str(*keys: bytes) -> str:
    return ",".join(f"{i}:{base64.b64encode(k).decode()}" for i, k in enumerate(keys, 1))


def _ring(*keys: bytes, active: int = 1, name: str = "T") -> crypto.KeyRing:
    return crypto.parse_key_ring(name, _ring_str(*keys), active)


K1, K2, K3 = os.urandom(32), os.urandom(32), os.urandom(32)


def test_roundtrip_keyno_and_mobile():
    ring = _ring(K1)
    pid = uuid.uuid4()
    env = crypto.seal(ring, crypto.REQUEST_KEYNO, pid, crypto.encode_keyno("10000000001"))
    assert len(env) == 52 and env[0] == 1 and crypto.envelope_key_version(env) == 1
    assert crypto.decode_keyno(crypto.open_envelope(ring, crypto.REQUEST_KEYNO, pid, env)) == "10000000001"
    menv = crypto.seal(ring, crypto.REQUEST_MOBILE, pid, crypto.encode_mobile("09000000001"))
    assert len(menv) == 42
    assert crypto.decode_mobile(crypto.open_envelope(ring, crypto.REQUEST_MOBILE, pid, menv)) == "09000000001"


def test_nonce_is_random():
    ring = _ring(K1)
    pid = uuid.uuid4()
    pt = crypto.encode_keyno("1")
    assert crypto.seal(ring, crypto.REQUEST_KEYNO, pid, pt) != crypto.seal(ring, crypto.REQUEST_KEYNO, pid, pt)


@pytest.mark.parametrize("mutate", ["wrong_row", "wrong_column", "tampered", "short", "format", "unknown_key"])
def test_open_rejects(mutate):
    ring = _ring(K1)
    pid = uuid.uuid4()
    env = crypto.seal(ring, crypto.REQUEST_KEYNO, pid, crypto.encode_keyno("123"))
    spec, row = crypto.REQUEST_KEYNO, pid
    if mutate == "wrong_row":
        row = uuid.uuid4()
    elif mutate == "wrong_column":
        spec = crypto.SUBSCRIPTION_KEYNO
    elif mutate == "tampered":
        env = env[:-1] + bytes([env[-1] ^ 1])
    elif mutate == "short":
        env = env[:-2]
    elif mutate == "format":
        env = b"\x02" + env[1:]
    elif mutate == "unknown_key":
        env = env[:1] + (9).to_bytes(2, "big") + env[3:]
    with pytest.raises(crypto.EnvelopeError):
        crypto.open_envelope(ring, spec, row, env)


def test_rotation_old_envelopes_still_open():
    old = _ring(K1)
    env = crypto.seal(old, crypto.REQUEST_KEYNO, pid := uuid.uuid4(), crypto.encode_keyno("42"))
    rotated = _ring(K1, K2, active=2)
    assert crypto.decode_keyno(crypto.open_envelope(rotated, crypto.REQUEST_KEYNO, pid, env)) == "42"
    assert crypto.envelope_key_version(crypto.seal(rotated, crypto.REQUEST_KEYNO, pid, crypto.encode_keyno("42"))) == 2


@pytest.mark.parametrize(
    "raw",
    [
        "",
        " 1:" + base64.b64encode(K1).decode(),
        "1:" + base64.b64encode(K1).decode() + ",1:" + base64.b64encode(K2).decode(),  # duplicate version
        "01:" + base64.b64encode(K1).decode(),  # leading zero
        "1:" + base64.b64encode(os.urandom(16)).decode(),  # wrong length
        "1:" + base64.b64encode(K1).decode()[:-1] + "!",  # invalid base64
        "1:" + base64.b64encode(b"\x00" * 32).decode(),  # degenerate
        "1:" + base64.b64encode(K1).decode() + ",2:" + base64.b64encode(K1).decode(),  # same key twice
        "40000:" + base64.b64encode(K1).decode(),  # out of range
        "1" + base64.b64encode(K1).decode(),  # missing colon
    ],
)
def test_key_ring_fail_fast(raw):
    with pytest.raises(crypto.KeyConfigError):
        crypto.parse_key_ring("T", raw, 1)


def test_active_version_must_exist():
    with pytest.raises(crypto.KeyConfigError):
        crypto.parse_key_ring("T", _ring_str(K1), 2)


def test_rings_must_be_disjoint():
    with pytest.raises(crypto.KeyConfigError):
        crypto.ensure_disjoint(_ring(K1, name="A"), _ring(K1, name="B"))
    crypto.ensure_disjoint(_ring(K1, name="A"), _ring(K2, name="B"), _ring(K3, name="C"))


def test_key_errors_never_contain_key_material():
    raw = "1:" + base64.b64encode(K1).decode() + ",1:" + base64.b64encode(K2).decode()
    with pytest.raises(crypto.KeyConfigError) as exc:
        crypto.parse_key_ring("T", raw, 1)
    assert base64.b64encode(K1).decode() not in str(exc.value)
    assert base64.b64encode(K2).decode() not in str(exc.value)


def test_hmac_deterministic_and_key_dependent():
    a, va = crypto.keyno_hmac(_ring(K1), "10000000001")
    b, _ = crypto.keyno_hmac(_ring(K1), "10000000001")
    c, _ = crypto.keyno_hmac(_ring(K2), "10000000001")
    d, _ = crypto.keyno_hmac(_ring(K1), "23046633641")
    assert a == b and a != c and a != d and len(a) == 32 and va == 1


def test_fixed_size_encodings():
    assert len(crypto.encode_keyno("1")) == len(crypto.encode_keyno("1" * 20)) == 21
    for bad in ("", "1" * 21, "12a"):
        with pytest.raises(ValueError):
            crypto.encode_keyno(bad)
    with pytest.raises(crypto.EnvelopeError):
        crypto.decode_keyno(bytes([3]) + b"123" + b"\x01" + b"\x00" * 16)  # non-zero padding
    with pytest.raises(ValueError):
        crypto.encode_mobile("9000000001")
