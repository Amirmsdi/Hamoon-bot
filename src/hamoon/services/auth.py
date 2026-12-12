"""Admin authentication: Argon2id passwords, TOTP (web login or Telegram step-up), server-side sessions.

* Only a SHA-256 of the session token is stored; the token lives in a cookie.
* A session starts at stage ``password`` and becomes ``mfa`` after a valid TOTP;
  only ``mfa`` sessions reach the panel (and only they may decide reviews, 0010).
* Failed passwords / TOTP codes count towards a lockout. TOTP steps cannot be replayed.
* Nothing secret (password, code, entered username) is ever logged or audited.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import os
import secrets
import struct
import time
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from cryptography.exceptions import InvalidKey
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from sqlalchemy.ext.asyncio import AsyncEngine

from hamoon.audit.writer import Actor, write_event
from hamoon.core import crypto
from hamoon.repositories import admins as repo

MIN_PASSWORD_LEN = 12
MAX_PASSWORD_LEN = 256
MAX_FAILURES = 5
LOCK_MINUTES = 15
SESSION_TTL = timedelta(hours=8)
IDLE_TIMEOUT = timedelta(minutes=60)
TOTP_STEP_S = 30
TOTP_DIGITS = 6


# --- passwords ---------------------------------------------------------------------------


def hash_password(password: str) -> str:
    check_password_policy(password)
    kdf = Argon2id(salt=os.urandom(16), length=32, iterations=3, lanes=4, memory_cost=64 * 1024)
    return kdf.derive_phc_encoded(password.encode("utf-8"))


def verify_password(password: str, encoded: str) -> bool:
    try:
        Argon2id.verify_phc_encoded(password.encode("utf-8"), encoded)
        return True
    except (InvalidKey, ValueError):
        return False


def check_password_policy(password: str) -> None:
    if not isinstance(password, str) or not MIN_PASSWORD_LEN <= len(password) <= MAX_PASSWORD_LEN:
        raise ValueError(f"password must be {MIN_PASSWORD_LEN}..{MAX_PASSWORD_LEN} characters")
    if password.strip() != password or len(set(password)) < 6:
        raise ValueError("password is too weak")


_DUMMY_HASH: str | None = None


def _dummy_hash() -> str:
    global _DUMMY_HASH
    if _DUMMY_HASH is None:
        _DUMMY_HASH = hash_password(secrets.token_urlsafe(24))
    return _DUMMY_HASH


# --- TOTP (RFC 6238, SHA-1, 6 digits, 30 s) ---------------------------------------------


def new_totp_secret() -> bytes:
    return os.urandom(crypto.TOTP_SECRET_LEN)


def totp_secret_b32(secret: bytes) -> str:
    return base64.b32encode(secret).decode("ascii").rstrip("=")


def totp_uri(secret: bytes, account: str, issuer: str = "Hamoon") -> str:
    return f"otpauth://totp/{issuer}:{account}?secret={totp_secret_b32(secret)}&issuer={issuer}&digits=6&period=30"


def totp_code(secret: bytes, step: int) -> str:
    digest = hmac.new(secret, struct.pack(">Q", step), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % (10**TOTP_DIGITS)
    return f"{value:0{TOTP_DIGITS}d}"


def totp_match(secret: bytes, code: str, *, now: float | None = None, last_step: int | None = None) -> int | None:
    """Returns the matched time step (for replay protection) or None. Window: +-1 step."""
    code = (code or "").strip()
    if len(code) != TOTP_DIGITS or not code.isdigit():
        return None
    current = int((time.time() if now is None else now) // TOTP_STEP_S)
    for step in (current - 1, current, current + 1):
        if last_step is not None and step <= last_step:
            continue
        if hmac.compare_digest(totp_code(secret, step), code):
            return step
    return None


# --- sessions ------------------------------------------------------------------------------


def token_hash(token: str) -> bytes:
    return hashlib.sha256(token.encode("ascii")).digest()


@dataclass(frozen=True, slots=True)
class WebIdentity:
    admin: repo.Admin
    session_id: int
    stage: str  # password | mfa


@dataclass(frozen=True, slots=True)
class LoginResult:
    token: str | None
    needs_enrollment: bool = False


def _now() -> datetime:
    return datetime.now(UTC)


class AuthService:
    def __init__(self, engine: AsyncEngine, admin_ring: crypto.KeyRing) -> None:
        self._engine = engine
        self._ring = admin_ring

    async def _audit(self, conn, event: str, *, admin_id: int | None, severity: str = "info", source: str = "web",
                     **meta) -> None:
        channel = {"auth_channel": source} if source in ("web", "admin_bot") else {}
        await write_event(conn, event, actor=Actor.system() if admin_id is None else Actor.admin(admin_id),
                          correlation_id=uuid.uuid4(), severity=severity, subject_admin_id=admin_id,
                          source=source, metadata={**channel, **meta} if event.startswith("auth.login")
                          or event == "auth.logout" else meta)

    async def _fail(self, conn, creds: repo.Credentials | None, admin_id: int | None, reason: str) -> None:
        if creds is not None:
            failures = creds.failed_attempts + 1
            cols: dict = {"failed_attempts": failures}
            if failures >= MAX_FAILURES:
                cols = {"failed_attempts": 0, "locked_until": _now() + timedelta(minutes=LOCK_MINUTES)}
            await repo.update_credentials(conn, creds.admin_id, **cols)
        # actor is system: the attempt is not (yet) an authenticated admin action
        await write_event(conn, "auth.login_failed", actor=Actor.system(), correlation_id=uuid.uuid4(),
                          severity="warning", subject_admin_id=admin_id, source="web",
                          metadata={"auth_channel": "web", "auth_failure": reason})

    async def login_password(self, username: str, password: str) -> LoginResult:
        username = (username or "").strip().lower()
        async with self._engine.begin() as conn:
            admin = await repo.by_username(conn, username) if len(username) <= 32 else None
            creds = await repo.credentials(conn, admin.id, lock=True) if admin else None
            if admin is None or creds is None:
                await asyncio.to_thread(verify_password, password or "", _dummy_hash())  # equal timing
                await self._fail(conn, None, None, "bad_credentials")
                return LoginResult(None)
            if admin.status != "active":
                await self._fail(conn, None, admin.id, "disabled")
                return LoginResult(None)
            if creds.password_hash is None:  # Telegram-only admin (0012): password login impossible
                await asyncio.to_thread(verify_password, password or "", _dummy_hash())  # equal timing
                await self._fail(conn, None, admin.id, "bad_credentials")
                return LoginResult(None)
            if creds.locked_until is not None and creds.locked_until > _now():
                await self._fail(conn, None, admin.id, "locked")
                return LoginResult(None)
            if not await asyncio.to_thread(verify_password, password or "", creds.password_hash):
                await self._fail(conn, creds, admin.id, "bad_credentials")
                return LoginResult(None)
            await repo.update_credentials(conn, admin.id, failed_attempts=0, locked_until=None)
            token = secrets.token_urlsafe(32)
            await repo.insert_session(conn, admin.id, token_hash(token), _now() + SESSION_TTL)
            return LoginResult(token, needs_enrollment=creds.totp_confirmed_at is None)

    async def resolve(self, token: str | None) -> WebIdentity | None:
        if not token or len(token) > 100:
            return None
        async with self._engine.begin() as conn:
            sess = await repo.session_by_hash(conn, token_hash(token), lock=True)
            if sess is None or sess.revoked_at is not None:
                return None
            now = _now()
            if sess.expires_at <= now or sess.last_seen_at + IDLE_TIMEOUT <= now:
                await repo.revoke_session(conn, sess.id, "replaced")
                return None
            admin = await repo.get(conn, sess.admin_id)
            if admin is None or admin.status != "active":
                await repo.revoke_session(conn, sess.id, "admin_disabled")
                return None
            await repo.touch_session(conn, sess.id)
            return WebIdentity(admin, sess.id, sess.stage)

    async def begin_enrollment(self, token: str) -> str | None:
        """Password-stage session of an admin without a confirmed TOTP. Reuses the pending
        (unconfirmed) secret if one exists, so reloading the page never invalidates a secret
        that was already scanned; otherwise stores a new one. Returns the otpauth URI or None."""
        ident = await self.resolve(token)
        if ident is None or ident.stage != "password":
            return None
        async with self._engine.begin() as conn:
            creds = await repo.credentials(conn, ident.admin.id, lock=True)
            if creds is None or creds.totp_confirmed_at is not None:
                return None
            if creds.totp_secret_enc is not None:
                try:
                    pending = crypto.open_envelope(self._ring, crypto.ADMIN_TOTP, ident.admin.public_id,
                                                   creds.totp_secret_enc)
                    return totp_uri(pending, ident.admin.username)
                except crypto.EnvelopeError:
                    pass  # sealed with another key ring: replace it below
            secret = new_totp_secret()
            enc = crypto.seal(self._ring, crypto.ADMIN_TOTP, ident.admin.public_id, secret)
            await repo.update_credentials(conn, ident.admin.id, totp_secret_enc=enc, totp_last_step=None)
        return totp_uri(secret, ident.admin.username)

    async def complete_mfa(self, token: str, code: str) -> bool:
        ident = await self.resolve(token)
        if ident is None or ident.stage != "password":
            return False
        async with self._engine.begin() as conn:
            creds = await repo.credentials(conn, ident.admin.id, lock=True)
            if creds is None or creds.totp_secret_enc is None:
                await self._fail(conn, None, ident.admin.id, "mfa_not_enrolled")
                return False
            if creds.locked_until is not None and creds.locked_until > _now():
                await self._fail(conn, None, ident.admin.id, "locked")
                return False
            try:
                secret = crypto.open_envelope(self._ring, crypto.ADMIN_TOTP, ident.admin.public_id,
                                              creds.totp_secret_enc)
            except crypto.EnvelopeError:  # sealed with another key ring: needs re-enrolment (CLI)
                await self._fail(conn, None, ident.admin.id, "mfa_not_enrolled")
                return False
            step = totp_match(secret, code, last_step=creds.totp_last_step)
            if step is None:
                await self._fail(conn, creds, ident.admin.id, "bad_totp")
                return False
            cols: dict = {"totp_last_step": step, "failed_attempts": 0}
            if creds.totp_confirmed_at is None:
                cols["totp_confirmed_at"] = _now()
                await self._audit(conn, "auth.mfa_enrolled", admin_id=ident.admin.id)
            await repo.update_credentials(conn, ident.admin.id, **cols)
            await repo.mark_session_mfa(conn, ident.session_id)
            await self._audit(conn, "auth.login_succeeded", admin_id=ident.admin.id)
            return True

    async def logout(self, token: str | None) -> None:
        ident = await self.resolve(token)
        if ident is None:
            return
        async with self._engine.begin() as conn:
            await repo.revoke_session(conn, ident.session_id, "logout")
            await self._audit(conn, "auth.logout", admin_id=ident.admin.id)


    # -- TOTP enrolment from the server console (secret never leaves the terminal) ------------

    async def cli_totp_begin(self, username: str, *, reset: bool = False) -> tuple[str, str]:
        """Pending TOTP secret for an active admin (Base32, otpauth URI). An unconfirmed secret
        is reused; a confirmed one is replaced only with ``reset`` (audited, sessions revoked).
        Telegram-only admins get a credentials row without password (0012)."""
        username = (username or "").strip().lower()
        async with self._engine.begin() as conn:
            admin = await repo.by_username(conn, username)
            if admin is None or admin.status != "active":
                raise TotpEnrolmentError("no active admin with this username")
            creds = await repo.credentials(conn, admin.id, lock=True)
            if creds is None:
                if admin.telegram_id is None:
                    raise TotpEnrolmentError("admin has neither a password nor a linked Telegram account")
                await repo.insert_credentials(conn, admin.id, None)
                creds = await repo.credentials(conn, admin.id, lock=True)
            if creds.totp_confirmed_at is not None:
                if not reset:
                    raise TotpEnrolmentError("TOTP already enrolled; use --reset to replace it")
                await repo.update_credentials(conn, admin.id, totp_secret_enc=None, totp_confirmed_at=None,
                                              totp_last_step=None, failed_attempts=0, locked_until=None)
                await repo.revoke_all_sessions(conn, admin.id, "admin_revoked")
                await write_event(conn, "auth.totp_reset", actor=Actor.system(), severity="warning",
                                  correlation_id=uuid.uuid4(), subject_admin_id=admin.id, source="cli")
                creds = await repo.credentials(conn, admin.id, lock=True)
            elif creds.totp_secret_enc is not None and not reset:
                try:
                    pending = crypto.open_envelope(self._ring, crypto.ADMIN_TOTP, admin.public_id,
                                                   creds.totp_secret_enc)
                    return totp_secret_b32(pending), totp_uri(pending, admin.username)
                except crypto.EnvelopeError:
                    pass  # sealed with another key ring: replace it
            secret = new_totp_secret()
            enc = crypto.seal(self._ring, crypto.ADMIN_TOTP, admin.public_id, secret)
            await repo.update_credentials(conn, admin.id, totp_secret_enc=enc, totp_last_step=None)
        return totp_secret_b32(secret), totp_uri(secret, admin.username)

    async def cli_totp_confirm(self, username: str, code: str) -> bool:
        username = (username or "").strip().lower()
        async with self._engine.begin() as conn:
            admin = await repo.by_username(conn, username)
            creds = await repo.credentials(conn, admin.id, lock=True) if admin else None
            if creds is None or creds.totp_secret_enc is None or creds.totp_confirmed_at is not None:
                return False
            try:
                secret = crypto.open_envelope(self._ring, crypto.ADMIN_TOTP, admin.public_id, creds.totp_secret_enc)
            except crypto.EnvelopeError:
                return False
            step = totp_match(secret, code)
            if step is None:
                return False
            await repo.update_credentials(conn, admin.id, totp_confirmed_at=_now(), totp_last_step=step,
                                          failed_attempts=0, locked_until=None)
            await write_event(conn, "auth.mfa_enrolled", actor=Actor.system(), correlation_id=uuid.uuid4(),
                              subject_admin_id=admin.id, source="cli")
            return True


# --- Telegram TOTP step-up (used inside the decision transaction, see ReviewService) -------


class TotpEnrolmentError(Exception):
    pass


class TotpRejected(Exception):
    """reason: bad_totp | locked | mfa_not_enrolled | rate_limited. ``counted`` failures
    increase the lockout counter (recorded in a separate transaction)."""

    def __init__(self, reason: str, *, counted: bool) -> None:
        super().__init__(reason)
        self.reason = reason
        self.counted = counted


class SlidingWindowLimiter:
    """In-process attempt limiter (per key). Complements the persistent lockout."""

    def __init__(self, max_events: int, window_s: float, clock=time.monotonic) -> None:
        self._max, self._window, self._clock = max_events, window_s, clock
        self._events: dict[object, list[float]] = {}

    def allow(self, key: object) -> bool:
        now = self._clock()
        recent = [t for t in self._events.get(key, []) if now - t < self._window]
        if len(recent) >= self._max:
            self._events[key] = recent
            return False
        recent.append(now)
        self._events[key] = recent
        return True


BOT_SESSION_TTL = timedelta(minutes=5)


async def consume_totp(conn, ring: crypto.KeyRing, admin: repo.Admin, code: str) -> int:
    """Verify and consume a TOTP step for ``admin`` (credentials row locked FOR UPDATE, so two
    concurrent uses of one code serialise and only the first succeeds). Raises TotpRejected."""
    creds = await repo.credentials(conn, admin.id, lock=True)
    if creds is None or creds.totp_secret_enc is None or creds.totp_confirmed_at is None:
        raise TotpRejected("mfa_not_enrolled", counted=False)
    if creds.locked_until is not None and creds.locked_until > _now():
        raise TotpRejected("locked", counted=False)
    try:
        secret = crypto.open_envelope(ring, crypto.ADMIN_TOTP, admin.public_id, creds.totp_secret_enc)
    except crypto.EnvelopeError:
        raise TotpRejected("mfa_not_enrolled", counted=False) from None
    step = totp_match(secret, code, last_step=creds.totp_last_step)
    if step is None:
        raise TotpRejected("bad_totp", counted=True)
    await repo.update_credentials(conn, admin.id, totp_last_step=step, failed_attempts=0)
    return step


async def open_bot_session(conn, admin: repo.Admin, telegram_id: int, step: int) -> int:
    """Single-use MFA session bound to the admin's Telegram id and the consumed TOTP step."""
    token = secrets.token_urlsafe(32)  # never stored or returned: the session is used and revoked at once
    sid = await repo.insert_bot_session(conn, admin.id, telegram_id, token_hash(token), _now() + BOT_SESSION_TTL)
    await repo.mark_bot_session_mfa(conn, sid, step)
    await write_event(conn, "auth.login_succeeded", actor=Actor.admin(admin.id), correlation_id=uuid.uuid4(),
                      subject_admin_id=admin.id, source="admin_bot", metadata={"auth_channel": "admin_bot"})
    return sid


async def record_totp_failure(engine: AsyncEngine, admin_id: int, reason: str, *, counted: bool) -> bool:
    """Separate transaction (the decision transaction was rolled back). Returns True when
    this failure locked the account."""
    locked = False
    async with engine.begin() as conn:
        creds = await repo.credentials(conn, admin_id, lock=True)
        if counted and creds is not None:
            failures = creds.failed_attempts + 1
            cols: dict = {"failed_attempts": failures}
            if failures >= MAX_FAILURES:
                cols = {"failed_attempts": 0, "locked_until": _now() + timedelta(minutes=LOCK_MINUTES)}
                locked = True
            await repo.update_credentials(conn, admin_id, **cols)
        await write_event(conn, "auth.login_failed", actor=Actor.system(), correlation_id=uuid.uuid4(),
                          severity="warning", subject_admin_id=admin_id, source="admin_bot",
                          metadata={"auth_channel": "admin_bot", "auth_failure": reason})
    return locked


__all__ = [
    "AuthService", "LoginResult", "WebIdentity", "hash_password", "verify_password", "check_password_policy",
    "totp_code", "totp_match", "totp_uri", "new_totp_secret", "token_hash", "consume_totp", "open_bot_session",
    "record_totp_failure", "SlidingWindowLimiter", "TotpRejected", "TotpEnrolmentError", "BOT_SESSION_TTL",
]
