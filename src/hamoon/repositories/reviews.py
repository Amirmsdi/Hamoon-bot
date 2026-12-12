"""SQL for the review queue and two-admin resolutions (migration 0010). Parameterized only.

Lock order everywhere: registration request -> review case -> resolution.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection

_REVIEW = "('submission_unknown','verification_unknown','needs_review')"


@dataclass(slots=True)
class QueueItem:
    request_public_id: uuid.UUID
    status: str
    hold_reason: str | None
    opened_at: datetime
    city_name: str | None
    pending_outcome: str | None
    pending_proposer: str | None


async def queue(conn: AsyncConnection, limit: int = 50) -> list[QueueItem]:
    rows = await conn.execute(
        text(
            f"""
            SELECT r.public_id, r.status, r.hold_reason, rc.opened_at, r.city_name, rr.outcome, a.display_name
              FROM hamoon.review_cases rc
              JOIN hamoon.registration_requests r ON r.id = rc.request_id
              LEFT JOIN hamoon.review_resolutions rr ON rr.request_id = r.id AND rr.state = 'pending'
              LEFT JOIN hamoon.admins a ON a.id = rr.proposed_by_admin_id
             WHERE r.status IN {_REVIEW}
             ORDER BY rc.opened_at
             LIMIT :n
            """
        ),
        {"n": limit},
    )
    return [QueueItem(*r) for r in rows]


@dataclass(slots=True)
class Case:
    request_id: int
    request_public_id: uuid.UUID
    user_id: int
    status: str
    hold_reason: str | None
    close_reason: str | None
    keyno_enc: bytes
    keyno_hmac: bytes
    keyno_hmac_key_version: int
    city_name: str | None
    usage_type: str | None
    verify_call_count: int
    last_http_status: int | None
    submitted_at: datetime | None
    server_expires_at: datetime | None
    created_at: datetime
    opened_at: datetime | None


_CASE_SELECT = """
    SELECT r.id, r.public_id, r.user_id, r.status, r.hold_reason, r.close_reason, r.keyno_enc, r.keyno_hmac,
           r.keyno_hmac_key_version, r.city_name, r.usage_type, r.verify_call_count, r.last_http_status,
           r.submitted_at, r.server_expires_at, r.created_at, rc.opened_at
      FROM hamoon.registration_requests r
      LEFT JOIN hamoon.review_cases rc ON rc.request_id = r.id
"""


async def case(conn: AsyncConnection, request_public_id: uuid.UUID, *, lock: bool = False) -> Case | None:
    suffix = " FOR UPDATE OF r" if lock else ""
    row = (await conn.execute(text(_CASE_SELECT + f" WHERE r.public_id = :p{suffix}"),
                              {"p": request_public_id})).first()
    return Case(*row) if row else None


async def case_by_request_id(conn: AsyncConnection, request_id: int, *, lock: bool = False) -> Case | None:
    suffix = " FOR UPDATE OF r" if lock else ""
    row = (await conn.execute(text(_CASE_SELECT + f" WHERE r.id = :i{suffix}"), {"i": request_id})).first()
    return Case(*row) if row else None


@dataclass(slots=True)
class Resolution:
    id: int
    public_id: uuid.UUID
    request_id: int
    outcome: str
    target_status: str
    close_reason: str
    note_enc: bytes
    state: str
    proposed_by_admin_id: int
    proposed_by_name: str
    proposed_source: str
    proposed_at: datetime
    expires_at: datetime
    decided_by_admin_id: int | None
    decided_by_name: str | None
    decided_at: datetime | None
    evidence_count: int


_RES_SELECT = """
    SELECT rr.id, rr.public_id, rr.request_id, rr.outcome, rr.target_status, rr.close_reason, rr.note_enc,
           rr.state, rr.proposed_by_admin_id, pa.display_name, rr.proposed_source, rr.proposed_at, rr.expires_at,
           rr.decided_by_admin_id, da.display_name, rr.decided_at,
           (SELECT count(*) FROM hamoon.review_evidence ev WHERE ev.resolution_id = rr.id)
      FROM hamoon.review_resolutions rr
      JOIN hamoon.admins pa ON pa.id = rr.proposed_by_admin_id
      LEFT JOIN hamoon.admins da ON da.id = rr.decided_by_admin_id
"""


async def resolutions_for(conn: AsyncConnection, request_id: int) -> list[Resolution]:
    rows = await conn.execute(text(_RES_SELECT + " WHERE rr.request_id = :r ORDER BY rr.proposed_at DESC"),
                              {"r": request_id})
    return [Resolution(*r) for r in rows]


async def resolution(conn: AsyncConnection, public_id: uuid.UUID) -> Resolution | None:
    row = (await conn.execute(text(_RES_SELECT + " WHERE rr.public_id = :p"), {"p": public_id})).first()
    return Resolution(*row) if row else None


async def lock_resolution(conn: AsyncConnection, resolution_id: int) -> str | None:
    """Locks the resolution row (after its request) and returns its current state."""
    return (
        await conn.execute(text("SELECT state FROM hamoon.review_resolutions WHERE id = :i FOR UPDATE"),
                           {"i": resolution_id})
    ).scalar_one_or_none()


async def insert_resolution(
    conn: AsyncConnection, *, public_id: uuid.UUID, request_id: int, outcome: str, note_enc: bytes,
    proposed_by: int, source: str,
) -> int:
    return (
        await conn.execute(
            text(
                "INSERT INTO hamoon.review_resolutions "
                "(public_id, request_id, outcome, note_enc, proposed_by_admin_id, proposed_source, expires_at) "
                "VALUES (:p, :r, :o, :n, :a, :s, pg_catalog.clock_timestamp() + interval '7 days') RETURNING id"
            ),
            {"p": public_id, "r": request_id, "o": outcome, "n": note_enc, "a": proposed_by, "s": source},
        )
    ).scalar_one()


async def insert_evidence(
    conn: AsyncConnection, *, resolution_id: int, evidence_type: str, reference_enc: bytes, added_by: int
) -> None:
    await conn.execute(
        text(
            "INSERT INTO hamoon.review_evidence (resolution_id, evidence_type, reference_enc, added_by_admin_id) "
            "VALUES (:r, :t, :e, :a)"
        ),
        {"r": resolution_id, "t": evidence_type, "e": reference_enc, "a": added_by},
    )


@dataclass(slots=True)
class Evidence:
    evidence_type: str
    reference_enc: bytes
    added_by_name: str
    added_at: datetime


async def evidence_for(conn: AsyncConnection, resolution_id: int) -> list[Evidence]:
    rows = await conn.execute(
        text(
            "SELECT ev.evidence_type, ev.reference_enc, a.display_name, ev.added_at FROM hamoon.review_evidence ev "
            "JOIN hamoon.admins a ON a.id = ev.added_by_admin_id WHERE ev.resolution_id = :r ORDER BY ev.id"
        ),
        {"r": resolution_id},
    )
    return [Evidence(*r) for r in rows]


async def close_resolution(
    conn: AsyncConnection, resolution_id: int, state: str, *, decided_by: int | None = None,
    decided_source: str | None = None, decided_session_id: int | None = None,
) -> None:
    await conn.execute(
        text(
            "UPDATE hamoon.review_resolutions SET state = :s, decided_by_admin_id = :d, decided_source = :src, "
            "decided_session_id = :sess WHERE id = :i"
        ),
        {"s": state, "d": decided_by, "src": decided_source, "sess": decided_session_id, "i": resolution_id},
    )


@dataclass(slots=True)
class PendingItem:
    resolution_public_id: uuid.UUID
    outcome: str
    proposed_by_admin_id: int
    proposed_by_name: str
    proposed_at: datetime
    expires_at: datetime
    request_public_id: uuid.UUID
    request_status: str
    evidence_count: int


async def pending_page(conn: AsyncConnection, offset: int, limit: int) -> tuple[list[PendingItem], int]:
    """Open (pending, not yet overdue) proposals, oldest deadline first."""
    rows = await conn.execute(
        text(
            """
            SELECT rr.public_id, rr.outcome, rr.proposed_by_admin_id, pa.display_name, rr.proposed_at,
                   rr.expires_at, r.public_id, r.status,
                   (SELECT count(*) FROM hamoon.review_evidence ev WHERE ev.resolution_id = rr.id)
              FROM hamoon.review_resolutions rr
              JOIN hamoon.admins pa ON pa.id = rr.proposed_by_admin_id
              JOIN hamoon.registration_requests r ON r.id = rr.request_id
             WHERE rr.state = 'pending' AND rr.expires_at > pg_catalog.clock_timestamp()
             ORDER BY rr.expires_at, rr.id LIMIT :l OFFSET :o
            """
        ),
        {"l": limit, "o": offset},
    )
    total = (await conn.execute(text(
        "SELECT count(*) FROM hamoon.review_resolutions WHERE state = 'pending' "
        "AND expires_at > pg_catalog.clock_timestamp()"))).scalar_one()
    return [PendingItem(*r) for r in rows], total


async def overdue_pending(conn: AsyncConnection, limit: int = 100) -> list[tuple[int, int]]:
    """(resolution id, request id) of overdue proposals."""
    rows = await conn.execute(
        text(
            "SELECT id, request_id FROM hamoon.review_resolutions "
            "WHERE state = 'pending' AND expires_at <= pg_catalog.clock_timestamp() ORDER BY expires_at LIMIT :n"
        ),
        {"n": limit},
    )
    return [(r[0], r[1]) for r in rows]


async def insert_review_subscription(
    conn: AsyncConnection, *, public_id: uuid.UUID, keyno_hmac: bytes, keyno_hmac_key_version: int,
    keyno_enc: bytes, owner_user_id: int, origin_request_id: int, origin_resolution_id: int,
    city_name: str | None, usage_type: str | None,
) -> int:
    return (
        await conn.execute(
            text(
                """
                INSERT INTO hamoon.subscriptions
                  (public_id, keyno_hmac, keyno_hmac_key_version, keyno_enc, owner_user_id, origin_request_id,
                   origin_resolution_id, karvar_state, karvar_state_source, karvar_state_at, ownership_basis,
                   city_name, usage_type)
                VALUES (:p, :h, :hv, :e, :o, :r, :rr, 'activated', 'review_resolution', pg_catalog.clock_timestamp(),
                        'otp_submitted_review_confirmed', :c, :ut)
                RETURNING id
                """
            ),
            {
                "p": public_id, "h": keyno_hmac, "hv": keyno_hmac_key_version, "e": keyno_enc, "o": owner_user_id,
                "r": origin_request_id, "rr": origin_resolution_id, "c": city_name, "ut": usage_type,
            },
        )
    ).scalar_one()


# --- search / dashboard / audit (read-only) ---------------------------------------------


@dataclass(slots=True)
class RequestSummary:
    public_id: uuid.UUID
    status: str
    hold_reason: str | None
    close_reason: str | None
    city_name: str | None
    created_at: datetime


async def requests_by_keyno_hmac(conn: AsyncConnection, keyno_hmac: bytes) -> list[RequestSummary]:
    rows = await conn.execute(
        text(
            "SELECT public_id, status, hold_reason, close_reason, city_name, created_at "
            "FROM hamoon.registration_requests WHERE keyno_hmac = :h ORDER BY created_at DESC LIMIT 20"
        ),
        {"h": keyno_hmac},
    )
    return [RequestSummary(*r) for r in rows]


async def recent_requests(conn: AsyncConnection, limit: int = 30) -> list[RequestSummary]:
    rows = await conn.execute(
        text(
            "SELECT public_id, status, hold_reason, close_reason, city_name, created_at "
            "FROM hamoon.registration_requests ORDER BY created_at DESC LIMIT :n"
        ),
        {"n": limit},
    )
    return [RequestSummary(*r) for r in rows]


async def subscription_exists(conn: AsyncConnection, keyno_hmac: bytes) -> bool:
    return (
        await conn.execute(text("SELECT EXISTS (SELECT 1 FROM hamoon.subscriptions WHERE keyno_hmac = :h)"),
                           {"h": keyno_hmac})
    ).scalar_one()


async def dashboard_counts(conn: AsyncConnection) -> dict[str, int]:
    rows = await conn.execute(text("SELECT status, count(*) FROM hamoon.registration_requests GROUP BY status"))
    counts = {f"requests.{s}": n for s, n in rows}
    counts["subscriptions"] = (await conn.execute(text("SELECT count(*) FROM hamoon.subscriptions"))).scalar_one()
    counts["users"] = (await conn.execute(text("SELECT count(*) FROM hamoon.users"))).scalar_one()
    counts["proposals.pending"] = (
        await conn.execute(text("SELECT count(*) FROM hamoon.review_resolutions WHERE state = 'pending'"))
    ).scalar_one()
    return counts


@dataclass(slots=True)
class AuditRow:
    occurred_at: datetime
    event_type: str
    severity: str
    actor_type: str
    actor_admin: str | None
    source: str
    request_public_id: uuid.UUID | None
    metadata: dict


async def recent_audit(conn: AsyncConnection, limit: int = 100) -> list[AuditRow]:
    rows = await conn.execute(
        text(
            """
            SELECT e.occurred_at, e.event_type, e.severity, e.actor_type, a.display_name, e.source, r.public_id,
                   e.metadata
              FROM hamoon.audit_events e
              LEFT JOIN hamoon.admins a ON a.id = e.actor_admin_id
              LEFT JOIN hamoon.registration_requests r ON r.id = e.request_id
             ORDER BY e.occurred_at DESC, e.id DESC
             LIMIT :n
            """
        ),
        {"n": limit},
    )
    return [AuditRow(*r) for r in rows]
