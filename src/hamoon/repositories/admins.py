"""SQL for admins, credentials and sessions (migrations 0010 / 0012). Parameterized only."""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection

_ADMIN_COLS = "id, public_id, username, display_name, role, status, telegram_id, created_at"


@dataclass(slots=True)
class Admin:
    id: int
    public_id: uuid.UUID
    username: str
    display_name: str
    role: str
    status: str
    telegram_id: int | None
    created_at: datetime


def _admin(row) -> Admin:
    return Admin(*row)


async def set_actor(conn: AsyncConnection, admin_id: int | None) -> None:
    """Transaction-local acting admin, re-checked by the 0010 triggers."""
    await conn.execute(
        text("SELECT pg_catalog.set_config('hamoon.actor_admin_id', :v, true)"),
        {"v": "" if admin_id is None else str(admin_id)},
    )


async def get(conn: AsyncConnection, admin_id: int, *, lock: bool = False) -> Admin | None:
    suffix = " FOR SHARE" if lock else ""
    row = (await conn.execute(text(f"SELECT {_ADMIN_COLS} FROM hamoon.admins WHERE id = :i{suffix}"),
                              {"i": admin_id})).first()
    return _admin(row) if row else None


async def by_public_id(conn: AsyncConnection, public_id: uuid.UUID, *, lock: bool = False) -> Admin | None:
    suffix = " FOR UPDATE" if lock else ""
    row = (await conn.execute(text(f"SELECT {_ADMIN_COLS} FROM hamoon.admins WHERE public_id = :p{suffix}"),
                              {"p": public_id})).first()
    return _admin(row) if row else None


async def by_username(conn: AsyncConnection, username: str) -> Admin | None:
    row = (await conn.execute(text(f"SELECT {_ADMIN_COLS} FROM hamoon.admins WHERE username = :u"),
                              {"u": username})).first()
    return _admin(row) if row else None


async def by_telegram_id(conn: AsyncConnection, telegram_id: int) -> Admin | None:
    row = (await conn.execute(text(f"SELECT {_ADMIN_COLS} FROM hamoon.admins WHERE telegram_id = :t"),
                              {"t": telegram_id})).first()
    return _admin(row) if row else None


async def list_all(conn: AsyncConnection) -> list[Admin]:
    rows = await conn.execute(text(f"SELECT {_ADMIN_COLS} FROM hamoon.admins ORDER BY id"))
    return [_admin(r) for r in rows]


async def count(conn: AsyncConnection) -> int:
    return (await conn.execute(text("SELECT count(*) FROM hamoon.admins"))).scalar_one()


async def insert(
    conn: AsyncConnection, *, username: str, display_name: str, role: str, telegram_id: int | None = None
) -> Admin:
    row = (
        await conn.execute(
            text(
                f"INSERT INTO hamoon.admins (username, display_name, role, telegram_id) VALUES (:u, :d, :r, :t) "
                f"RETURNING {_ADMIN_COLS}"
            ),
            {"u": username, "d": display_name, "r": role, "t": telegram_id},
        )
    ).one()
    return _admin(row)


_ADMIN_UPDATABLE = frozenset({"role", "status", "telegram_id", "display_name"})


async def update(conn: AsyncConnection, admin_id: int, **cols) -> None:
    unknown = set(cols) - _ADMIN_UPDATABLE
    if unknown or not cols:
        raise ValueError(f"not updatable: {sorted(unknown)}")
    assignments = ", ".join(f"{c} = :{c}" for c in cols)
    await conn.execute(text(f"UPDATE hamoon.admins SET {assignments} WHERE id = :_id"), {**cols, "_id": admin_id})


# --- credentials -------------------------------------------------------------------------


@dataclass(slots=True)
class Credentials:
    admin_id: int
    password_hash: str | None  # NULL = Telegram-only admin, password login impossible (0012)
    totp_secret_enc: bytes | None
    totp_confirmed_at: datetime | None
    totp_last_step: int | None
    failed_attempts: int
    locked_until: datetime | None


async def credentials(conn: AsyncConnection, admin_id: int, *, lock: bool = False) -> Credentials | None:
    suffix = " FOR UPDATE" if lock else ""
    row = (
        await conn.execute(
            text(
                "SELECT admin_id, password_hash, totp_secret_enc, totp_confirmed_at, totp_last_step, "
                f"failed_attempts, locked_until FROM hamoon.admin_credentials WHERE admin_id = :a{suffix}"
            ),
            {"a": admin_id},
        )
    ).first()
    return Credentials(*row) if row else None


async def insert_credentials(conn: AsyncConnection, admin_id: int, password_hash: str | None) -> None:
    await conn.execute(
        text("INSERT INTO hamoon.admin_credentials (admin_id, password_hash) VALUES (:a, :h)"),
        {"a": admin_id, "h": password_hash},
    )


_CRED_UPDATABLE = frozenset(
    {"password_hash", "password_changed_at", "totp_secret_enc", "totp_confirmed_at", "totp_last_step",
     "failed_attempts", "locked_until"}
)


async def update_credentials(conn: AsyncConnection, admin_id: int, **cols) -> None:
    unknown = set(cols) - _CRED_UPDATABLE
    if unknown or not cols:
        raise ValueError(f"not updatable: {sorted(unknown)}")
    assignments = ", ".join(f"{c} = :{c}" for c in cols)
    await conn.execute(
        text(f"UPDATE hamoon.admin_credentials SET {assignments} WHERE admin_id = :_id"), {**cols, "_id": admin_id}
    )


# --- sessions ----------------------------------------------------------------------------


@dataclass(slots=True)
class SessionRow:
    id: int
    admin_id: int
    stage: str
    created_at: datetime
    last_seen_at: datetime
    expires_at: datetime
    revoked_at: datetime | None


async def insert_session(conn: AsyncConnection, admin_id: int, token_hash: bytes, expires_at: datetime) -> int:
    return (
        await conn.execute(
            text(
                "INSERT INTO hamoon.admin_sessions (admin_id, token_hash, expires_at) VALUES (:a, :h, :e) RETURNING id"
            ),
            {"a": admin_id, "h": token_hash, "e": expires_at},
        )
    ).scalar_one()


async def insert_bot_session(
    conn: AsyncConnection, admin_id: int, telegram_id: int, token_hash: bytes, expires_at: datetime
) -> int:
    """Single-use Telegram step-up session (0012): must reach MFA and be revoked in this transaction."""
    return (
        await conn.execute(
            text(
                "INSERT INTO hamoon.admin_sessions (admin_id, token_hash, expires_at, channel, telegram_id) "
                "VALUES (:a, :h, :e, 'admin_bot', :t) RETURNING id"
            ),
            {"a": admin_id, "h": token_hash, "e": expires_at, "t": telegram_id},
        )
    ).scalar_one()


async def mark_bot_session_mfa(conn: AsyncConnection, session_id: int, totp_step: int) -> None:
    result = await conn.execute(
        text(
            "UPDATE hamoon.admin_sessions SET stage = 'mfa', mfa_at = pg_catalog.clock_timestamp(), "
            "mfa_totp_step = :s WHERE id = :i AND stage = 'password' AND revoked_at IS NULL AND channel = 'admin_bot'"
        ),
        {"i": session_id, "s": totp_step},
    )
    if result.rowcount != 1:
        raise RuntimeError("bot session could not reach MFA")


async def session_by_hash(conn: AsyncConnection, token_hash: bytes, *, lock: bool = False) -> SessionRow | None:
    suffix = " FOR UPDATE" if lock else ""
    row = (
        await conn.execute(
            text(
                "SELECT id, admin_id, stage, created_at, last_seen_at, expires_at, revoked_at "
                f"FROM hamoon.admin_sessions WHERE token_hash = :h{suffix}"
            ),
            {"h": token_hash},
        )
    ).first()
    return SessionRow(*row) if row else None


async def touch_session(conn: AsyncConnection, session_id: int) -> None:
    await conn.execute(
        text("UPDATE hamoon.admin_sessions SET last_seen_at = pg_catalog.clock_timestamp() WHERE id = :i"),
        {"i": session_id},
    )


async def mark_session_mfa(conn: AsyncConnection, session_id: int) -> None:
    await conn.execute(
        text(
            "UPDATE hamoon.admin_sessions SET stage = 'mfa', mfa_at = pg_catalog.clock_timestamp() "
            "WHERE id = :i AND stage = 'password' AND revoked_at IS NULL"
        ),
        {"i": session_id},
    )


async def revoke_session(conn: AsyncConnection, session_id: int, reason: str) -> None:
    await conn.execute(
        text(
            "UPDATE hamoon.admin_sessions SET revoked_at = pg_catalog.clock_timestamp(), revoke_reason = :r "
            "WHERE id = :i AND revoked_at IS NULL"
        ),
        {"i": session_id, "r": reason},
    )


async def revoke_all_sessions(conn: AsyncConnection, admin_id: int, reason: str) -> int:
    result = await conn.execute(
        text(
            "UPDATE hamoon.admin_sessions SET revoked_at = pg_catalog.clock_timestamp(), revoke_reason = :r "
            "WHERE admin_id = :a AND revoked_at IS NULL"
        ),
        {"a": admin_id, "r": reason},
    )
    return result.rowcount
