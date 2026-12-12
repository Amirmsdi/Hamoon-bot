"""Admin management + the shared RBAC transaction helper used by every admin service.

Every admin operation runs in ``admin_tx``: the acting admin is set for the
transaction (re-checked by the 0010 triggers), re-read with ``FOR SHARE`` (so a
role/status change takes effect immediately) and the permission is checked.
Denials are audited (``security.rbac_denied``) in their own transaction.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import re
import uuid
from collections.abc import AsyncIterator
from dataclasses import dataclass
from datetime import UTC, datetime

from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from hamoon.audit.writer import Actor, write_event
from hamoon.repositories import admins as repo
from hamoon.repositories import reviews as rrepo
from hamoon.services.auth import hash_password
from hamoon.services.permissions import (
    AdminStatus,
    Permission,
    Role,
    can_create,
    can_manage,
    can_reactivate,
    has,
)

log = logging.getLogger("hamoon.admin")
USERNAME_RE = re.compile(r"^[a-z][a-z0-9_.-]{2,31}$")
SOURCES = frozenset({"web", "admin_bot", "cli"})


@dataclass(frozen=True, slots=True)
class AdminContext:
    admin_id: int
    source: str  # web | admin_bot | cli
    cid: uuid.UUID
    session_id: int | None = None  # web MFA session (required for review decisions)

    def __post_init__(self) -> None:
        if self.source not in SOURCES:
            raise ValueError("invalid admin source")


class AdminError(Exception):
    code = "error"


class Forbidden(AdminError):
    code = "forbidden"

    def __init__(self, permission: Permission | None = None, reason: str = "forbidden") -> None:
        super().__init__(reason)
        self.permission = permission
        self.reason = reason


class NotFound(AdminError):
    code = "not_found"


class Invalid(AdminError):
    code = "invalid"

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


async def _audit_denied(engine: AsyncEngine, ctx: AdminContext, permission: Permission) -> None:
    try:
        async with engine.begin() as conn:
            await write_event(conn, "security.rbac_denied", actor=Actor.admin(ctx.admin_id), severity="warning",
                              correlation_id=ctx.cid, source=ctx.source, metadata={"permission": str(permission)})
    except Exception as exc:  # noqa: BLE001 - the denial itself must still reach the caller
        log.error("could not audit an RBAC denial: %s", type(exc).__name__)


@contextlib.asynccontextmanager
async def admin_tx(
    engine: AsyncEngine, ctx: AdminContext, permission: Permission | None
) -> AsyncIterator[tuple[AsyncConnection, repo.Admin]]:
    try:
        async with engine.begin() as conn:
            await repo.set_actor(conn, ctx.admin_id)
            actor = await repo.get(conn, ctx.admin_id, lock=True)
            if actor is None or actor.status != AdminStatus.ACTIVE:
                raise Forbidden(None, "inactive")
            if permission is not None and not has(actor.role, permission):
                raise Forbidden(permission)
            yield conn, actor
    except Forbidden as exc:
        if exc.permission is not None:
            await _audit_denied(engine, ctx, exc.permission)
        raise


def validate_username(username: str) -> str:
    username = (username or "").strip().lower()
    if not USERNAME_RE.match(username):
        raise Invalid("username must be 3-32 chars: a-z, 0-9, _ . - (starting with a letter)")
    return username


def validate_display_name(name: str) -> str:
    name = (name or "").strip()
    if not 1 <= len(name) <= 100:
        raise Invalid("display name must be 1-100 characters")
    return name


class AdminService:
    def __init__(self, engine: AsyncEngine) -> None:
        self._engine = engine

    # -- bootstrap (CLI only) ------------------------------------------------------------

    async def bootstrap_owner(self, username: str, display_name: str, password: str) -> repo.Admin:
        username, display_name = validate_username(username), validate_display_name(display_name)
        try:
            password_hash = await asyncio.to_thread(hash_password, password)
        except ValueError as exc:
            raise Invalid(str(exc)) from None
        async with self._engine.begin() as conn:
            await repo.set_actor(conn, None)
            if await repo.count(conn) > 0:
                raise Invalid("an admin already exists; the first owner can only be created once")
            admin = await repo.insert(conn, username=username, display_name=display_name, role=Role.OWNER)
            await repo.insert_credentials(conn, admin.id, password_hash)
            await write_event(conn, "admin.created", actor=Actor.system(), correlation_id=uuid.uuid4(),
                              subject_admin_id=admin.id, source="cli", metadata={"role": str(Role.OWNER)})
        return admin

    async def set_password_cli(self, username: str, password: str) -> None:
        """Recovery from the server console: new password, unlock, revoke all sessions."""
        try:
            password_hash = await asyncio.to_thread(hash_password, password)
        except ValueError as exc:
            raise Invalid(str(exc)) from None
        async with self._engine.begin() as conn:
            admin = await repo.by_username(conn, validate_username(username))
            if admin is None:
                raise NotFound("admin not found")
            creds = await repo.credentials(conn, admin.id, lock=True)
            if creds is None or creds.password_hash is None:
                # Telegram-only admin (0012): password login can never be switched on (also a DB rule)
                raise Invalid("this admin has no password login (Telegram-only)")
            await repo.update_credentials(conn, admin.id, password_hash=password_hash, failed_attempts=0,
                                          locked_until=None, password_changed_at=datetime.now(UTC))
            await repo.revoke_all_sessions(conn, admin.id, "admin_revoked")
            await write_event(conn, "auth.password_changed", actor=Actor.system(), severity="warning",
                              correlation_id=uuid.uuid4(), subject_admin_id=admin.id, source="cli")

    async def link_owner_telegram_cli(self, username: str, telegram_id: int) -> repo.Admin:
        """Server console: link an OWNER account to its own Telegram id (self-link by the owner,
        allowed by the 0010 rules). Refuses non-owners and ids already linked elsewhere."""
        if not 0 < telegram_id < 10**15:
            raise Invalid("invalid Telegram id")
        async with self._engine.begin() as conn:
            admin = await repo.by_username(conn, validate_username(username))
            if admin is None:
                raise NotFound("admin not found")
            if admin.role != Role.OWNER or admin.status != AdminStatus.ACTIVE:
                raise Invalid("only an active owner can be linked from the console")
            other = await repo.by_telegram_id(conn, telegram_id)
            if other is not None and other.id != admin.id:
                raise Invalid("Telegram id already linked to another admin")
            if admin.telegram_id == telegram_id:
                return admin
            await repo.set_actor(conn, admin.id)
            await repo.update(conn, admin.id, telegram_id=telegram_id)
            await write_event(conn, "admin.telegram_linked", actor=Actor.admin(admin.id), correlation_id=uuid.uuid4(),
                              subject_admin_id=admin.id, source="cli")
            return await repo.get(conn, admin.id)

    # -- identity for the admin bot ----------------------------------------------------------

    async def active_admin_for_telegram(self, telegram_id: int) -> repo.Admin | None:
        async with self._engine.begin() as conn:
            admin = await repo.by_telegram_id(conn, telegram_id)
        return admin if admin is not None and admin.status == AdminStatus.ACTIVE else None

    # -- management ----------------------------------------------------------------------------

    async def list_admins(self, ctx: AdminContext) -> list[repo.Admin]:
        async with admin_tx(self._engine, ctx, Permission.ADMINS_VIEW) as (conn, _):
            return await repo.list_all(conn)

    async def create_admin(
        self, ctx: AdminContext, *, username: str, display_name: str, role: str, password: str
    ) -> repo.Admin:
        username, display_name = validate_username(username), validate_display_name(display_name)
        role = Role(role)
        try:
            password_hash = await asyncio.to_thread(hash_password, password)
        except ValueError as exc:
            raise Invalid(str(exc)) from None
        async with admin_tx(self._engine, ctx, Permission.ADMINS_MANAGE) as (conn, actor):
            if not can_create(actor.role, role):
                raise Forbidden(Permission.ADMINS_MANAGE, "role not allowed")
            if await repo.by_username(conn, username) is not None:
                raise Invalid("username already exists")
            admin = await repo.insert(conn, username=username, display_name=display_name, role=role)
            await repo.insert_credentials(conn, admin.id, password_hash)
            await write_event(conn, "admin.created", actor=Actor.admin(actor.id), correlation_id=ctx.cid,
                              subject_admin_id=admin.id, source=ctx.source, metadata={"role": str(role)})
            return admin

    async def create_telegram_admin(
        self, ctx: AdminContext, *, telegram_id: int, role: str, display_name: str | None = None
    ) -> repo.Admin:
        """Add an admin identified only by Telegram id (the bot is the admin interface; no
        password). Owner only (permission admins.manage)."""
        role = Role(role)
        if not 0 < telegram_id < 10**15:
            raise Invalid("invalid Telegram id")
        username = f"tg{telegram_id}"
        display_name = validate_display_name(display_name or f"Telegram {telegram_id}")
        async with admin_tx(self._engine, ctx, Permission.ADMINS_MANAGE) as (conn, actor):
            if not can_create(actor.role, role):
                raise Forbidden(Permission.ADMINS_MANAGE, "role not allowed")
            if await repo.by_telegram_id(conn, telegram_id) is not None or await repo.by_username(conn, username):
                raise Invalid("this Telegram id is already an admin")
            admin = await repo.insert(conn, username=username, display_name=display_name, role=role,
                                      telegram_id=telegram_id)
            await write_event(conn, "admin.created", actor=Actor.admin(actor.id), correlation_id=ctx.cid,
                              subject_admin_id=admin.id, source=ctx.source, metadata={"role": str(role)})
            return admin

    async def admin_detail(self, ctx: AdminContext, public_id: uuid.UUID) -> repo.Admin:
        async with admin_tx(self._engine, ctx, Permission.ADMINS_VIEW) as (conn, _):
            admin = await repo.by_public_id(conn, public_id)
            if admin is None:
                raise NotFound("admin not found")
            return admin

    async def _target(self, conn, actor: repo.Admin, public_id: uuid.UUID) -> repo.Admin:
        target = await repo.by_public_id(conn, public_id, lock=True)
        if target is None:
            raise NotFound("admin not found")
        if target.id == actor.id:
            raise Forbidden(Permission.ADMINS_MANAGE, "self")
        return target

    async def change_role(self, ctx: AdminContext, target_public_id: uuid.UUID, new_role: str) -> None:
        new_role = Role(new_role)
        async with admin_tx(self._engine, ctx, Permission.ADMINS_MANAGE) as (conn, actor):
            target = await self._target(conn, actor, target_public_id)
            if target.role == new_role:
                return
            if not can_manage(actor.role, target.role, new_role):
                raise Forbidden(Permission.ADMINS_MANAGE, "role not allowed")
            await repo.update(conn, target.id, role=str(new_role))
            await write_event(conn, "admin.role_changed", actor=Actor.admin(actor.id), severity="warning",
                              correlation_id=ctx.cid, subject_admin_id=target.id, source=ctx.source,
                              metadata={"from_role": target.role, "to_role": str(new_role)})

    async def set_status(self, ctx: AdminContext, target_public_id: uuid.UUID, status: str) -> None:
        status = AdminStatus(status)
        async with admin_tx(self._engine, ctx, Permission.ADMINS_MANAGE) as (conn, actor):
            target = await self._target(conn, actor, target_public_id)
            if target.status == status:
                return
            if status is AdminStatus.ACTIVE:
                if not can_reactivate(actor.role):
                    raise Forbidden(Permission.ADMINS_MANAGE, "only an owner can reactivate")
            elif not can_manage(actor.role, target.role):
                raise Forbidden(Permission.ADMINS_MANAGE, "role not allowed")
            await repo.update(conn, target.id, status=str(status))
            if status is AdminStatus.DISABLED:
                await repo.revoke_all_sessions(conn, target.id, "admin_disabled")
            await write_event(conn, "admin.status_changed", actor=Actor.admin(actor.id), severity="warning",
                              correlation_id=ctx.cid, subject_admin_id=target.id, source=ctx.source,
                              metadata={"from_admin_status": target.status, "admin_status": str(status)})

    async def link_telegram(self, ctx: AdminContext, target_public_id: uuid.UUID, telegram_id: int | None) -> None:
        if telegram_id is not None and not (0 < telegram_id < 10**15):
            raise Invalid("invalid Telegram id")
        async with admin_tx(self._engine, ctx, Permission.ADMINS_MANAGE) as (conn, actor):
            target = await repo.by_public_id(conn, target_public_id, lock=True)
            if target is None:
                raise NotFound("admin not found")
            if target.id == actor.id:
                if actor.role != Role.OWNER:
                    raise Forbidden(Permission.ADMINS_MANAGE, "self")
            elif not can_manage(actor.role, target.role):
                raise Forbidden(Permission.ADMINS_MANAGE, "role not allowed")
            if telegram_id is not None:
                other = await repo.by_telegram_id(conn, telegram_id)
                if other is not None and other.id != target.id:
                    raise Invalid("Telegram id already linked to another admin")
            await repo.update(conn, target.id, telegram_id=telegram_id)
            await write_event(conn, "admin.telegram_linked", actor=Actor.admin(actor.id), correlation_id=ctx.cid,
                              subject_admin_id=target.id, source=ctx.source)

    # -- read-only views ---------------------------------------------------------------------------

    async def dashboard(self, ctx: AdminContext) -> dict[str, int]:
        async with admin_tx(self._engine, ctx, Permission.DASHBOARD_VIEW) as (conn, _):
            return await rrepo.dashboard_counts(conn)

    async def audit_log(self, ctx: AdminContext, limit: int = 100) -> list[rrepo.AuditRow]:
        async with admin_tx(self._engine, ctx, Permission.AUDIT_VIEW) as (conn, _):
            return await rrepo.recent_audit(conn, min(max(limit, 1), 500))
