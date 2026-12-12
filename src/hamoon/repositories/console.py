"""Read models and the few writes of the Telegram admin console. Parameterised SQL only;
list queries are paginated (LIMIT/OFFSET) and return (rows, total)."""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection

REQUEST_FILTERS = {
    "all": None,
    "otp": ("awaiting_access_confirmation", "awaiting_otp", "verifying"),
    "review": ("submission_unknown", "verification_unknown", "needs_review"),
    "failed": ("failed", "expired", "cancelled", "withdrawn"),
    "verified": ("verified",),
}
AUDIT_CATEGORIES = ("user", "registration", "consent", "karvar", "review", "security", "system", "admin", "auth")


@dataclass(slots=True)
class UserRow:
    id: int
    telegram_id: int | None
    first_name: str | None
    username: str | None
    status: str
    start_count: int
    first_seen_at: datetime
    last_seen_at: datetime
    subscriptions: int
    open_requests: int


_USER_SELECT = """
    SELECT u.id, u.telegram_id, u.first_name, u.username, u.status, u.start_count, u.first_seen_at, u.last_seen_at,
           (SELECT count(*) FROM hamoon.subscriptions s WHERE s.owner_user_id = u.id),
           (SELECT count(*) FROM hamoon.registration_requests r WHERE r.user_id = u.id
             AND r.status NOT IN ('verified','failed','expired','cancelled'))
      FROM hamoon.users u
"""


async def users_page(conn: AsyncConnection, offset: int, limit: int) -> tuple[list[UserRow], int]:
    rows = await conn.execute(text(_USER_SELECT + " ORDER BY u.last_seen_at DESC, u.id DESC LIMIT :l OFFSET :o"),
                              {"l": limit, "o": offset})
    total = (await conn.execute(text("SELECT count(*) FROM hamoon.users"))).scalar_one()
    return [UserRow(*r) for r in rows], total


async def user_by_id(conn: AsyncConnection, user_id: int, *, lock: bool = False) -> UserRow | None:
    if lock:
        await conn.execute(text("SELECT 1 FROM hamoon.users WHERE id = :i FOR UPDATE"), {"i": user_id})
    row = (await conn.execute(text(_USER_SELECT + " WHERE u.id = :i"), {"i": user_id})).first()
    return UserRow(*row) if row else None


async def user_by_telegram(conn: AsyncConnection, telegram_id: int) -> UserRow | None:
    row = (await conn.execute(text(_USER_SELECT + " WHERE u.telegram_id = :t"), {"t": telegram_id})).first()
    return UserRow(*row) if row else None


async def set_user_status(conn: AsyncConnection, user_id: int, status: str) -> None:
    await conn.execute(text("UPDATE hamoon.users SET status = :s WHERE id = :i"), {"s": status, "i": user_id})


async def user_status(conn: AsyncConnection, user_id: int) -> str | None:
    return (await conn.execute(text("SELECT status FROM hamoon.users WHERE id = :i"), {"i": user_id})).scalar()


@dataclass(slots=True)
class SubscriptionRow:
    public_id: uuid.UUID
    keyno_enc: bytes
    owner_user_id: int
    owner_telegram_id: int | None
    city_name: str | None
    usage_type: str | None
    listing_state: str
    source: str
    created_at: datetime
    origin_request_id: int


_SUB_SELECT = """
    SELECT s.public_id, s.keyno_enc, s.owner_user_id, u.telegram_id, s.city_name, s.usage_type, s.listing_state,
           s.karvar_state_source, s.created_at, s.origin_request_id
      FROM hamoon.subscriptions s JOIN hamoon.users u ON u.id = s.owner_user_id
"""


async def subscriptions_page(conn: AsyncConnection, offset: int, limit: int) -> tuple[list[SubscriptionRow], int]:
    rows = await conn.execute(text(_SUB_SELECT + " ORDER BY s.created_at DESC LIMIT :l OFFSET :o"),
                              {"l": limit, "o": offset})
    total = (await conn.execute(text("SELECT count(*) FROM hamoon.subscriptions"))).scalar_one()
    return [SubscriptionRow(*r) for r in rows], total


async def subscription_by_public_id(conn: AsyncConnection, public_id: uuid.UUID) -> SubscriptionRow | None:
    row = (await conn.execute(text(_SUB_SELECT + " WHERE s.public_id = :p"), {"p": public_id})).first()
    return SubscriptionRow(*row) if row else None


async def subscription_by_hmac(conn: AsyncConnection, keyno_hmac: bytes) -> SubscriptionRow | None:
    row = (await conn.execute(text(_SUB_SELECT + " WHERE s.keyno_hmac = :h"), {"h": keyno_hmac})).first()
    return SubscriptionRow(*row) if row else None


async def subscriptions_of_user(conn: AsyncConnection, user_id: int) -> list[SubscriptionRow]:
    rows = await conn.execute(text(_SUB_SELECT + " WHERE s.owner_user_id = :u ORDER BY s.created_at"), {"u": user_id})
    return [SubscriptionRow(*r) for r in rows]


@dataclass(slots=True)
class RequestRow:
    public_id: uuid.UUID
    user_id: int
    telegram_id: int | None
    status: str
    hold_reason: str | None
    close_reason: str | None
    city_name: str | None
    created_at: datetime
    status_changed_at: datetime


async def requests_page(
    conn: AsyncConnection, flt: str, offset: int, limit: int, user_id: int | None = None
) -> tuple[list[RequestRow], int]:
    statuses = REQUEST_FILTERS[flt]
    where, params = ["true"], {"l": limit, "o": offset}
    if statuses:
        where.append("r.status = ANY(:st)")
        params["st"] = list(statuses)
    if user_id is not None:
        where.append("r.user_id = :u")
        params["u"] = user_id
    cond = " AND ".join(where)
    rows = await conn.execute(
        text(
            "SELECT r.public_id, r.user_id, u.telegram_id, r.status, r.hold_reason, r.close_reason, r.city_name, "
            "r.created_at, r.status_changed_at FROM hamoon.registration_requests r "
            f"JOIN hamoon.users u ON u.id = r.user_id WHERE {cond} "
            "ORDER BY r.status_changed_at DESC, r.id DESC LIMIT :l OFFSET :o"
        ),
        params,
    )
    total = (await conn.execute(text(f"SELECT count(*) FROM hamoon.registration_requests r WHERE {cond}"),
                                {k: v for k, v in params.items() if k not in ("l", "o")})).scalar_one()
    return [RequestRow(*r) for r in rows], total


@dataclass(slots=True)
class AuditEntry:
    occurred_at: datetime
    event_type: str
    severity: str
    actor_type: str
    actor_admin: str | None
    source: str
    subject_telegram_id: int | None
    request_public_id: uuid.UUID | None
    metadata: dict


async def audit_page(
    conn: AsyncConnection, *, offset: int, limit: int, category: str | None = None, user_id: int | None = None,
    days: int | None = None, request_id: int | None = None,
) -> tuple[list[AuditEntry], int]:
    where, params = ["true"], {"l": limit, "o": offset}
    if category:
        where.append("split_part(e.event_type, '.', 1) = :c")
        params["c"] = category
    if user_id is not None:
        where.append("e.subject_user_id = :u")
        params["u"] = user_id
    if request_id is not None:
        where.append("e.request_id = :r")
        params["r"] = request_id
    if days:
        where.append("e.occurred_at >= pg_catalog.clock_timestamp() - make_interval(days => :d)")
        params["d"] = days
    cond = " AND ".join(where)
    rows = await conn.execute(
        text(
            "SELECT e.occurred_at, e.event_type, e.severity, e.actor_type, a.display_name, e.source, u.telegram_id, "
            "r.public_id, e.metadata FROM hamoon.audit_events e "
            "LEFT JOIN hamoon.admins a ON a.id = e.actor_admin_id "
            "LEFT JOIN hamoon.users u ON u.id = e.subject_user_id "
            "LEFT JOIN hamoon.registration_requests r ON r.id = e.request_id "
            f"WHERE {cond} ORDER BY e.occurred_at DESC, e.id DESC LIMIT :l OFFSET :o"
        ),
        params,
    )
    total = (await conn.execute(text(f"SELECT count(*) FROM hamoon.audit_events e WHERE {cond}"),
                                {k: v for k, v in params.items() if k not in ("l", "o")})).scalar_one()
    return [AuditEntry(*r) for r in rows], total


@dataclass(slots=True)
class Stats:
    users: int
    active_users_7d: int
    blocked_users: int
    subscriptions: int
    requests_by_status: dict[str, int]
    per_day: list[tuple[str, int, int, int, int]]  # day, new users, new requests, verified, failed/unknown


async def stats(conn: AsyncConnection, days: int) -> Stats:
    users, active, blocked = (await conn.execute(text(
        "SELECT count(*), count(*) FILTER (WHERE last_seen_at >= now() - interval '7 days'), "
        "count(*) FILTER (WHERE status = 'blocked') FROM hamoon.users"))).one()
    subs = (await conn.execute(text("SELECT count(*) FROM hamoon.subscriptions"))).scalar_one()
    by_status = {s: n for s, n in await conn.execute(
        text("SELECT status, count(*) FROM hamoon.registration_requests GROUP BY status"))}
    per_day = await conn.execute(
        text(
            """
            SELECT to_char(d, 'YYYY-MM-DD'),
                   (SELECT count(*) FROM hamoon.users u
                     WHERE u.first_seen_at >= d AND u.first_seen_at < d + interval '1 day'),
                   (SELECT count(*) FROM hamoon.registration_requests r
                     WHERE r.created_at >= d AND r.created_at < d + interval '1 day'),
                   (SELECT count(*) FROM hamoon.registration_requests r WHERE r.status = 'verified'
                      AND r.verified_at >= d AND r.verified_at < d + interval '1 day'),
                   (SELECT count(*) FROM hamoon.registration_requests r
                     WHERE r.status IN ('failed','submission_unknown','verification_unknown','needs_review')
                       AND r.status_changed_at >= d AND r.status_changed_at < d + interval '1 day')
              FROM generate_series(date_trunc('day', now()) - make_interval(days => :n - 1), date_trunc('day', now()),
                                   interval '1 day') d
             ORDER BY d DESC
            """
        ),
        {"n": days},
    )
    return Stats(users, active, blocked, subs, by_status, [tuple(r) for r in per_day])


@dataclass(slots=True)
class SystemStatus:
    db_ok: bool
    last_karvar_call: tuple[str, str, int | None, datetime] | None  # endpoint, outcome, http, at
    karvar_calls_24h: int
    worker_last: dict[str, tuple[str, datetime]]  # job -> (status, finished/started at)
    open_reviews: int


async def system_status(conn: AsyncConnection) -> SystemStatus:
    ok = (await conn.execute(text("SELECT 1"))).scalar_one() == 1
    last = (await conn.execute(text(
        "SELECT endpoint, outcome_class, http_status, started_at FROM hamoon.karvar_api_calls "
        "ORDER BY id DESC LIMIT 1"))).first()
    n24 = (await conn.execute(text(
        "SELECT count(*) FROM hamoon.karvar_api_calls WHERE started_at >= now() - interval '24 hours'"))).scalar_one()
    workers = {job: (st, at) for job, st, at in await conn.execute(text(
        "SELECT DISTINCT ON (job) job, status, COALESCE(finished_at, started_at) FROM hamoon.worker_runs "
        "ORDER BY job, id DESC"))}
    reviews = (await conn.execute(text(
        "SELECT count(*) FROM hamoon.registration_requests "
        "WHERE status IN ('submission_unknown','verification_unknown','needs_review')"))).scalar_one()
    return SystemStatus(ok, tuple(last) if last else None, n24, workers, reviews)
