"""Telegram admin console: users, subscriptions, requests, reports, audit, system status.

All methods run in ``admin_tx`` (acting admin re-read with FOR SHARE, permission checked,
denials audited). Subscription numbers are only ever returned masked; mobiles, OTPs and
tokens are never read. Lists are paginated.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from hamoon.audit.writer import Actor, write_event
from hamoon.core import crypto
from hamoon.core.normalize import InvalidInput, normalize_keyno
from hamoon.repositories import console as repo
from hamoon.services.admin import AdminContext, Forbidden, Invalid, NotFound, admin_tx
from hamoon.services.permissions import Permission, has
from hamoon.services.review import UNDECRYPTABLE_MASK, mask_keyno

PAGE_SIZE = 8
MAX_DAYS = 90


@dataclass(slots=True)
class Page:
    items: list
    total: int
    page: int
    pages: int


def _page(rows, total: int, page: int) -> Page:
    return Page(rows, total, page, max(1, (total + PAGE_SIZE - 1) // PAGE_SIZE))


def _offset(page: int) -> int:
    return max(page, 0) * PAGE_SIZE


@dataclass(slots=True)
class MaskedSubscription:
    row: repo.SubscriptionRow
    masked_keyno: str


@dataclass(slots=True)
class UserDetail:
    user: repo.UserRow
    subscriptions: list[MaskedSubscription]
    is_admin: bool


@dataclass(slots=True)
class SubscriptionDetail:
    sub: MaskedSubscription
    history: list[repo.AuditEntry]


class ConsoleService:
    def __init__(self, engine: AsyncEngine, keys: crypto.Crypto, karvar_enabled_calls: frozenset[str]) -> None:
        self._engine = engine
        self._keys = keys
        self._enabled = karvar_enabled_calls

    def _mask(self, row: repo.SubscriptionRow) -> MaskedSubscription:
        try:
            keyno = crypto.decode_keyno(
                crypto.open_envelope(self._keys.keyno_enc, crypto.SUBSCRIPTION_KEYNO, row.public_id, row.keyno_enc)
            )
            return MaskedSubscription(row, mask_keyno(keyno))
        except crypto.EnvelopeError:
            return MaskedSubscription(row, UNDECRYPTABLE_MASK)

    # -- users ------------------------------------------------------------------------------

    async def users(self, ctx: AdminContext, page: int = 0) -> Page:
        async with admin_tx(self._engine, ctx, Permission.USERS_VIEW) as (conn, _):
            rows, total = await repo.users_page(conn, _offset(page), PAGE_SIZE)
            return _page(rows, total, page)

    async def user_by_telegram(self, ctx: AdminContext, telegram_id: int) -> repo.UserRow:
        async with admin_tx(self._engine, ctx, Permission.USERS_VIEW) as (conn, _):
            user = await repo.user_by_telegram(conn, telegram_id)
            if user is None:
                raise NotFound("user not found")
            return user

    async def user(self, ctx: AdminContext, user_id: int) -> UserDetail:
        async with admin_tx(self._engine, ctx, Permission.USERS_VIEW) as (conn, actor):
            user = await repo.user_by_id(conn, user_id)
            if user is None:
                raise NotFound("user not found")
            subs = []
            if has(actor.role, Permission.SUBSCRIPTIONS_VIEW):
                subs = [self._mask(s) for s in await repo.subscriptions_of_user(conn, user_id)]
            is_admin = user.telegram_id is not None and bool((await conn.execute(text(
                "SELECT EXISTS (SELECT 1 FROM hamoon.admins WHERE telegram_id = :t AND status = 'active')"),
                {"t": user.telegram_id})).scalar())
            return UserDetail(user, subs, is_admin)

    async def user_history(self, ctx: AdminContext, user_id: int, page: int = 0) -> Page:
        async with admin_tx(self._engine, ctx, Permission.USERS_VIEW) as (conn, _):
            rows, total = await repo.audit_page(conn, offset=_offset(page), limit=PAGE_SIZE, user_id=user_id)
            return _page(rows, total, page)

    async def set_user_blocked(self, ctx: AdminContext, user_id: int, blocked: bool) -> str:
        new = "blocked" if blocked else "active"
        async with admin_tx(self._engine, ctx, Permission.USERS_MANAGE) as (conn, actor):
            if (await conn.execute(text("SELECT to_regproc('hamoon.users_status_guard')"))).scalar() is None:
                raise Invalid("user blocking needs migration 0011")
            user = await repo.user_by_id(conn, user_id, lock=True)
            if user is None:
                raise NotFound("user not found")
            if user.status not in ("active", "blocked"):
                raise Invalid("user status cannot be changed here")
            if user.status == new:
                return new
            if blocked and user.telegram_id is not None and (await conn.execute(text(
                    "SELECT EXISTS (SELECT 1 FROM hamoon.admins WHERE telegram_id = :t AND status = 'active')"),
                    {"t": user.telegram_id})).scalar():
                raise Forbidden(Permission.USERS_MANAGE, "active admins cannot be blocked as users")
            await repo.set_user_status(conn, user_id, new)
            await write_event(conn, "admin.user_status_changed", actor=Actor.admin(actor.id), severity="warning",
                              correlation_id=ctx.cid, subject_user_id=user_id, source=ctx.source,
                              metadata={"from_user_status": user.status, "user_status": new})
            return new

    # -- subscriptions ----------------------------------------------------------------------------

    async def subscriptions(self, ctx: AdminContext, page: int = 0) -> Page:
        async with admin_tx(self._engine, ctx, Permission.SUBSCRIPTIONS_VIEW) as (conn, _):
            rows, total = await repo.subscriptions_page(conn, _offset(page), PAGE_SIZE)
            return _page([self._mask(r) for r in rows], total, page)

    async def find_subscription(self, ctx: AdminContext, raw_keyno: str) -> MaskedSubscription:
        try:
            keyno = normalize_keyno(raw_keyno)
        except InvalidInput as exc:
            raise Invalid(exc.code) from None
        digest, _ = crypto.keyno_hmac(self._keys.privacy_hmac, keyno)
        async with admin_tx(self._engine, ctx, Permission.SUBSCRIPTIONS_VIEW) as (conn, _):
            row = await repo.subscription_by_hmac(conn, digest)
            if row is None:
                raise NotFound("subscription not found")
            return self._mask(row)

    async def subscription(self, ctx: AdminContext, public_id: uuid.UUID) -> SubscriptionDetail:
        async with admin_tx(self._engine, ctx, Permission.SUBSCRIPTIONS_VIEW) as (conn, actor):
            row = await repo.subscription_by_public_id(conn, public_id)
            if row is None:
                raise NotFound("subscription not found")
            history = []
            if has(actor.role, Permission.REQUESTS_VIEW):
                history, _ = await repo.audit_page(conn, offset=0, limit=15, request_id=row.origin_request_id)
            return SubscriptionDetail(self._mask(row), history)

    # -- requests / reports / audit / status ----------------------------------------------------------

    async def requests(self, ctx: AdminContext, flt: str = "all", page: int = 0) -> Page:
        if flt not in repo.REQUEST_FILTERS:
            raise Invalid("unknown filter")
        async with admin_tx(self._engine, ctx, Permission.REQUESTS_VIEW) as (conn, _):
            rows, total = await repo.requests_page(conn, flt, _offset(page), PAGE_SIZE)
            return _page(rows, total, page)

    async def stats(self, ctx: AdminContext, days: int = 7) -> repo.Stats:
        days = min(max(int(days), 1), MAX_DAYS)
        async with admin_tx(self._engine, ctx, Permission.DASHBOARD_VIEW) as (conn, _):
            return await repo.stats(conn, days)

    async def audit(self, ctx: AdminContext, *, category: str | None = None, days: int | None = None,
                    telegram_id: int | None = None, page: int = 0) -> Page:
        if category is not None and category not in repo.AUDIT_CATEGORIES:
            raise Invalid("unknown category")
        if days is not None:
            days = min(max(int(days), 1), MAX_DAYS)
        async with admin_tx(self._engine, ctx, Permission.AUDIT_VIEW) as (conn, _):
            user_id = None
            if telegram_id is not None:
                user = await repo.user_by_telegram(conn, telegram_id)
                if user is None:
                    raise NotFound("user not found")
                user_id = user.id
            rows, total = await repo.audit_page(conn, offset=_offset(page), limit=PAGE_SIZE, category=category,
                                                user_id=user_id, days=days)
            return _page(rows, total, page)

    async def status(self, ctx: AdminContext) -> tuple[repo.SystemStatus, list[str]]:
        async with admin_tx(self._engine, ctx, Permission.DASHBOARD_VIEW) as (conn, _):
            return await repo.system_status(conn), sorted(self._enabled)
