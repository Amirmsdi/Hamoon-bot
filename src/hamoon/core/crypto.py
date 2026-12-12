"""Field encryption (AES-256-GCM envelopes) and keyed hashing (HMAC-SHA256).

Envelope v1 layout (bytes):
    [0]      format version = 0x01
    [1:3]    key version, uint16 big-endian (1..32767)
    [3:15]   96-bit random nonce
    [15:-16] ciphertext (fixed-size plaintext, see FieldSpec)
    [-16:]   GCM authentication tag

AAD binds an envelope to its table, column, row ``public_id`` and header, so
an envelope copied to another row, column or key version fails authentication.

Key rings come from environment variables in the form ``"1:<base64>,2:<base64>"``
(standard base64 with padding, exactly 32 bytes after decoding). Any malformed
ring makes startup fail (``KeyConfigError``); nothing falls back to plaintext.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import os
import uuid
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

FORMAT_V1 = 0x01
_HEADER_LEN = 3
_NONCE_LEN = 12
_TAG_LEN = 16
_KEY_LEN = 32
_MAX_KEY_VERSION = 32767


class KeyConfigError(ValueError):
    """Key material is missing or invalid. Raised at startup (fail fast)."""


class EnvelopeError(ValueError):
    """Envelope is malformed, uses an unknown key, or failed authentication."""


@dataclass(frozen=True, slots=True)
class KeyRing:
    name: str
    keys: dict[int, bytes]
    active_version: int

    @property
    def active_key(self) -> bytes:
        return self.keys[self.active_version]


def parse_key_ring(name: str, raw: str, active_version: int) -> KeyRing:
    """Strictly parse ``"<version>:<base64-32-bytes>,..."``. Never echoes key bytes."""
    if raw is None or not raw.strip():
        raise KeyConfigError(f"{name}: key ring is empty")
    keys: dict[int, bytes] = {}
    for entry in raw.split(","):
        if entry != entry.strip() or not entry:
            raise KeyConfigError(f"{name}: empty entry or surrounding whitespace")
        parts = entry.split(":")
        if len(parts) != 2:
            raise KeyConfigError(f"{name}: each entry must be '<version>:<base64>'")
        version_s, key_b64 = parts
        if not version_s.isdigit() or version_s.startswith("0"):
            raise KeyConfigError(f"{name}: key version must be a positive integer without leading zeros")
        version = int(version_s)
        if not 1 <= version <= _MAX_KEY_VERSION:
            raise KeyConfigError(f"{name}: key version out of range 1..{_MAX_KEY_VERSION}")
        if version in keys:
            raise KeyConfigError(f"{name}: duplicate key version {version}")
        if len(key_b64) != 44:
            raise KeyConfigError(f"{name}: key {version} must be 44 base64 characters (32 bytes)")
        try:
            key = base64.b64decode(key_b64, validate=True)
        except (binascii.Error, ValueError):
            raise KeyConfigError(f"{name}: key {version} is not valid base64") from None
        if len(key) != _KEY_LEN:
            raise KeyConfigError(f"{name}: key {version} must decode to exactly 32 bytes")
        if len(set(key)) == 1:
            raise KeyConfigError(f"{name}: key {version} is degenerate (all bytes equal)")
        if key in keys.values():
            raise KeyConfigError(f"{name}: the same key is used for two versions")
        keys[version] = key
    if active_version not in keys:
        raise KeyConfigError(f"{name}: active version {active_version} is not in the key ring")
    return KeyRing(name=name, keys=keys, active_version=active_version)


def ensure_disjoint(*rings: KeyRing) -> None:
    """No key may be shared between purposes (encryption vs HMAC, keyno vs mobile)."""
    seen: dict[bytes, str] = {}
    for ring in rings:
        for key in ring.keys.values():
            if key in seen:
                raise KeyConfigError(f"{ring.name} reuses a key from {seen[key]}")
            seen[key] = ring.name


@dataclass(frozen=True, slots=True)
class FieldSpec:
    """A fixed-size plaintext field stored in a specific table/column."""

    table: str
    column: str
    plaintext_len: int

    @property
    def envelope_len(self) -> int:
        return _HEADER_LEN + _NONCE_LEN + self.plaintext_len + _TAG_LEN


# Fixed sizes so ciphertext length never leaks the value's length.
KEYNO_PLAINTEXT_LEN = 21  # 1 length byte + up to 20 ASCII digits, NUL padded
MOBILE_PLAINTEXT_LEN = 11  # "09" + 9 digits

REQUEST_KEYNO = FieldSpec("registration_requests", "keyno_enc", KEYNO_PLAINTEXT_LEN)
REQUEST_MOBILE = FieldSpec("registration_requests", "mobile_enc", MOBILE_PLAINTEXT_LEN)
SUBSCRIPTION_KEYNO = FieldSpec("subscriptions", "keyno_enc", KEYNO_PLAINTEXT_LEN)
# Admin data (ring ADMIN_DATA_ENC_KEYS). AAD public_id: admin / resolution public_id.
TOTP_SECRET_LEN = 20
REFERENCE_MAX_BYTES = 64
NOTE_MAX_BYTES = 400
ADMIN_TOTP = FieldSpec("admin_credentials", "totp_secret_enc", TOTP_SECRET_LEN)
EVIDENCE_REFERENCE = FieldSpec("review_evidence", "reference_enc", 2 + REFERENCE_MAX_BYTES)
RESOLUTION_NOTE = FieldSpec("review_resolutions", "note_enc", 2 + NOTE_MAX_BYTES)


def _aad(spec: FieldSpec, public_id: uuid.UUID, header: bytes) -> bytes:
    return (
        b"hamoon\x00"
        + spec.table.encode()
        + b"\x00"
        + spec.column.encode()
        + b"\x00v1\x00"
        + public_id.bytes
        + header
    )


def seal(ring: KeyRing, spec: FieldSpec, public_id: uuid.UUID, plaintext: bytes) -> bytes:
    if len(plaintext) != spec.plaintext_len:
        raise ValueError(f"plaintext for {spec.column} must be exactly {spec.plaintext_len} bytes")
    version = ring.active_version
    header = bytes([FORMAT_V1]) + version.to_bytes(2, "big")
    nonce = os.urandom(_NONCE_LEN)
    ct_and_tag = AESGCM(ring.active_key).encrypt(nonce, plaintext, _aad(spec, public_id, header))
    envelope = header + nonce + ct_and_tag
    assert len(envelope) == spec.envelope_len
    return envelope


def open_envelope(ring: KeyRing, spec: FieldSpec, public_id: uuid.UUID, envelope: bytes) -> bytes:
    if not isinstance(envelope, bytes | bytearray | memoryview):
        raise EnvelopeError("envelope must be bytes")
    envelope = bytes(envelope)
    if len(envelope) != spec.envelope_len:
        raise EnvelopeError("envelope has the wrong length")
    if envelope[0] != FORMAT_V1:
        raise EnvelopeError("unknown envelope format version")
    version = int.from_bytes(envelope[1:3], "big")
    key = ring.keys.get(version)
    if key is None:
        raise EnvelopeError("envelope uses an unknown key version")
    header = envelope[:_HEADER_LEN]
    nonce = envelope[_HEADER_LEN : _HEADER_LEN + _NONCE_LEN]
    try:
        return AESGCM(key).decrypt(nonce, envelope[_HEADER_LEN + _NONCE_LEN :], _aad(spec, public_id, header))
    except InvalidTag:
        raise EnvelopeError("envelope failed authentication") from None


def envelope_key_version(envelope: bytes) -> int:
    return int.from_bytes(bytes(envelope)[1:3], "big")


# --- fixed-size encodings ---------------------------------------------------------


def encode_keyno(keyno: str) -> bytes:
    if not (1 <= len(keyno) <= 20) or not keyno.isascii() or not keyno.isdigit():
        raise ValueError("keyno must be 1..20 ASCII digits")
    raw = keyno.encode("ascii")
    return bytes([len(raw)]) + raw + b"\x00" * (20 - len(raw))


def decode_keyno(plaintext: bytes) -> str:
    n = plaintext[0]
    body, pad = plaintext[1 : 1 + n], plaintext[1 + n :]
    if not 1 <= n <= 20 or pad.strip(b"\x00") or not body.isdigit():
        raise EnvelopeError("decrypted keyno is malformed")
    return body.decode("ascii")


def encode_mobile(mobile: str) -> bytes:
    if len(mobile) != 11 or not mobile.startswith("09") or not mobile.isdigit():
        raise ValueError("mobile must be normalized as 09xxxxxxxxx")
    return mobile.encode("ascii")


def decode_mobile(plaintext: bytes) -> str:
    value = plaintext.decode("ascii", errors="strict")
    if len(value) != 11 or not value.startswith("09") or not value.isdigit():
        raise EnvelopeError("decrypted mobile is malformed")
    return value


def encode_text(value: str, max_bytes: int) -> bytes:
    """UTF-8 text padded to a fixed size (2-byte length prefix), so length does not leak."""
    raw = value.encode("utf-8")
    if not raw or len(raw) > max_bytes:
        raise ValueError(f"text must be 1..{max_bytes} UTF-8 bytes")
    return len(raw).to_bytes(2, "big") + raw + b"\x00" * (max_bytes - len(raw))


def decode_text(plaintext: bytes) -> str:
    n = int.from_bytes(plaintext[:2], "big")
    body, pad = plaintext[2 : 2 + n], plaintext[2 + n :]
    if not 1 <= n <= len(plaintext) - 2 or pad.strip(b"\x00"):
        raise EnvelopeError("decrypted text is malformed")
    try:
        return body.decode("utf-8")
    except UnicodeDecodeError:
        raise EnvelopeError("decrypted text is malformed") from None


# --- keyed hashing -------------------------------------------------------------------


def keyno_hmac(ring: KeyRing, keyno: str) -> tuple[bytes, int]:
    """Deterministic pseudonym for uniqueness/lookup. Returns (digest, key_version)."""
    digest = hmac.new(ring.active_key, b"hamoon:keyno:v1:" + keyno.encode("ascii"), hashlib.sha256)
    return digest.digest(), ring.active_version


@dataclass(frozen=True, slots=True)
class Crypto:
    keyno_enc: KeyRing
    mobile_enc: KeyRing
    privacy_hmac: KeyRing


def build_admin_ring(settings, *others: KeyRing) -> KeyRing:  # settings: AdminCryptoSettings
    ring = parse_key_ring(
        "ADMIN_DATA_ENC_KEYS", settings.admin_data_enc_keys.get_secret_value(), settings.admin_data_enc_active_version
    )
    ensure_disjoint(ring, *others)
    return ring


def build_crypto(settings) -> Crypto:  # settings: hamoon.core.config.CryptoSettings
    keyno = parse_key_ring(
        "KEYNO_ENC_KEYS", settings.keyno_enc_keys.get_secret_value(), settings.keyno_enc_active_version
    )
    mobile = parse_key_ring(
        "MOBILE_ENC_KEYS", settings.mobile_enc_keys.get_secret_value(), settings.mobile_enc_active_version
    )
    hm = parse_key_ring(
        "PRIVACY_HMAC_KEYS",
        settings.privacy_hmac_keys.get_secret_value(),
        settings.privacy_hmac_active_version,
    )
    ensure_disjoint(keyno, mobile, hm)
    return Crypto(keyno_enc=keyno, mobile_enc=mobile, privacy_hmac=hm)
