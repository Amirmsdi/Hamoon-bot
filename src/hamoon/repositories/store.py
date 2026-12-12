"""SQL data access. Every function takes an open connection/transaction from
the caller; nothing here commits. The schema is defined by the Alembic
migrations (hand-written SQL), so queries are explicit ``text()`` statements.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection

from hamoon.karvar.outcomes import CallRecord

# ---------------------------------------------------------------- users / sessions


async def upsert_user(
    conn: AsyncConnection,
    telegram_id: int,
    *,
    first_name: str | None,
    last_name: str | None,
    username: str | None,
    language_code: str | None,
    count_start: bool,
) -> tuple[int, bool]:
    row = (
        await conn.execute(
            text(
                """
                INSERT INTO hamoon.users (telegram_id, first_name, last_name, username, language_code, start_count)
                VALUES (:tg, :fn, :ln, :un, :lc, CASE WHEN :count THEN 1 ELSE 0 END)
                ON CONFLICT (telegram_id) DO UPDATE SET
                  first_name = EXCLUDED.first_name,
                  last_name = EXCLUDED.last_name,
                  username = EXCLUDED.username,
                  language_code = EXCLUDED.language_code,
                  last_seen_at = pg_catalog.clock_timestamp(),
                  start_count = hamoon.users.start_count + CASE WHEN :count THEN 1 ELSE 0 END
                RETURNING id, (xmax = 0) AS inserted
                """
            ),
            {
                "tg": telegram_id, "fn": first_name, "ln": last_name, "un": username,
                "lc": language_code, "count": count_start,
            },
        )
    ).one()
    await conn.execute(
        text("INSERT INTO hamoon.user_sessions (user_id) VALUES (:u) ON CONFLICT (user_id) DO NOTHING"),
        {"u": row.id},
    )
    return row.id, bool(row.inserted)


async def user_status(conn: AsyncConnection, user_id: int) -> str | None:
    return (await conn.execute(text("SELECT status FROM hamoon.users WHERE id = :u"), {"u": user_id})).scalar()


async def increment_start_count(conn: AsyncConnection, user_id: int) -> None:
    await conn.execute(
        text("UPDATE hamoon.users SET start_count = start_count + 1 WHERE id = :u"), {"u": user_id}
    )


@dataclass(slots=True)
class Session:
    user_id: int
    state: str
    active_request_id: int | None
    consent_text_id: int | None
    consent_accepted_at: datetime | None


async def lock_session(conn: AsyncConnection, user_id: int) -> Session:
    row = (
        await conn.execute(
            text(
                "SELECT user_id, state, active_request_id, consent_text_id, consent_accepted_at "
                "FROM hamoon.user_sessions WHERE user_id = :u FOR UPDATE"
            ),
            {"u": user_id},
        )
    ).one()
    return Session(*row)


async def set_session(
    conn: AsyncConnection,
    user_id: int,
    state: str,
    *,
    active_request_id: int | None = None,
    consent_text_id: int | None = None,
    consent_accepted_at: datetime | None = None,
) -> None:
    await conn.execute(
        text(
            "UPDATE hamoon.user_sessions SET state = :s, active_request_id = :r, "
            "consent_text_id = :c, consent_accepted_at = :ca WHERE user_id = :u"
        ),
        {"s": state, "r": active_request_id, "c": consent_text_id, "ca": consent_accepted_at, "u": user_id},
    )


async def reset_session_if_pointing(conn: AsyncConnection, request_id: int) -> None:
    await conn.execute(
        text(
            "UPDATE hamoon.user_sessions SET state = 'idle', active_request_id = NULL, "
            "consent_text_id = NULL, consent_accepted_at = NULL WHERE active_request_id = :r"
        ),
        {"r": request_id},
    )


# ---------------------------------------------------------------- consents


async def active_consent_text(conn: AsyncConnection, version: str) -> tuple[int, str] | None:
    row = (
        await conn.execute(
            text(
                "SELECT id, body FROM hamoon.consent_texts "
                "WHERE kind = 'registration' AND version = :v AND retired_at IS NULL"
            ),
            {"v": version},
        )
    ).first()
    return (row.id, row.body) if row else None


async def insert_consent(
    conn: AsyncConnection,
    *,
    user_id: int,
    consent_text_id: int,
    request_id: int | None,
    decision: str,
    decided_at: datetime,
) -> None:
    await conn.execute(
        text(
            "INSERT INTO hamoon.consents (user_id, consent_text_id, kind, request_id, decision, decided_at) "
            "VALUES (:u, :t, 'registration', :r, :d, :at)"
        ),
        {"u": user_id, "t": consent_text_id, "r": request_id, "d": decision, "at": decided_at},
    )


# ---------------------------------------------------------------- requests


@dataclass(slots=True)
class Request:
    id: int
    public_id: uuid.UUID
    user_id: int
    status: str
    hold_reason: str | None
    keyno_enc: bytes
    keyno_hmac: bytes
    keyno_hmac_key_version: int
    mobile_enc: bytes | None
    city_name: str | None
    usage_type: str | None
    verify_call_count: int
    verify_not_sent_count: int
    bot_unclassified_verify_rejections: int
    server_expires_at: datetime | None
    user_withdrew_at: datetime | None
    created_at: datetime


_REQ_COLS = (
    "id, public_id, user_id, status, hold_reason, keyno_enc, keyno_hmac, keyno_hmac_key_version, "
    "mobile_enc, city_name, usage_type, verify_call_count, verify_not_sent_count, "
    "bot_unclassified_verify_rejections, server_expires_at, user_withdrew_at, created_at"
)


def _req(row: Any) -> Request:
    return Request(
        id=row.id,
        public_id=row.public_id,
        user_id=row.user_id,
        status=row.status,
        hold_reason=row.hold_reason,
        keyno_enc=bytes(row.keyno_enc),
        keyno_hmac=bytes(row.keyno_hmac),
        keyno_hmac_key_version=row.keyno_hmac_key_version,
        mobile_enc=bytes(row.mobile_enc) if row.mobile_enc is not None else None,
        city_name=row.city_name,
        usage_type=row.usage_type,
        verify_call_count=row.verify_call_count,
        verify_not_sent_count=row.verify_not_sent_count,
        bot_unclassified_verify_rejections=row.bot_unclassified_verify_rejections,
        server_expires_at=row.server_expires_at,
        user_withdrew_at=row.user_withdrew_at,
        created_at=row.created_at,
    )


async def insert_request(
    conn: AsyncConnection,
    *,
    public_id: uuid.UUID,
    user_id: int,
    keyno_hmac: bytes,
    keyno_hmac_key_version: int,
    keyno_enc: bytes,
) -> Request:
    row = (
        await conn.execute(
            text(
                f"""
                INSERT INTO hamoon.registration_requests
                  (public_id, user_id, keyno_hmac, keyno_hmac_key_version, keyno_enc, status)
                VALUES (:p, :u, :h, :hv, :e, 'awaiting_consent')
                RETURNING {_REQ_COLS}
                """
            ),
            {"p": public_id, "u": user_id, "h": keyno_hmac, "hv": keyno_hmac_key_version, "e": keyno_enc},
        )
    ).one()
    return _req(row)


async def lock_request(conn: AsyncConnection, request_id: int) -> Request | None:
    row = (
        await conn.execute(
            text(f"SELECT {_REQ_COLS} FROM hamoon.registration_requests WHERE id = :i FOR UPDATE"),
            {"i": request_id},
        )
    ).first()
    return _req(row) if row else None


async def lock_request_by_public_id(conn: AsyncConnection, public_id: uuid.UUID) -> Request | None:
    row = (
        await conn.execute(
            text(f"SELECT {_REQ_COLS} FROM hamoon.registration_requests WHERE public_id = :p FOR UPDATE"),
            {"p": public_id},
        )
    ).first()
    return _req(row) if row else None


async def open_request_for_keyno(conn: AsyncConnection, keyno_hmac: bytes) -> Request | None:
    row = (
        await conn.execute(
            text(
                f"SELECT {_REQ_COLS} FROM hamoon.registration_requests WHERE keyno_hmac = :h "
                "AND status NOT IN ('verified','failed','expired','cancelled')"
            ),
            {"h": keyno_hmac},
        )
    ).first()
    return _req(row) if row else None


async def interactive_request_for_user(conn: AsyncConnection, user_id: int) -> Request | None:
    row = (
        await conn.execute(
            text(
                f"SELECT {_REQ_COLS} FROM hamoon.registration_requests WHERE user_id = :u AND status IN "
                "('awaiting_consent','submitting','awaiting_access_confirmation','awaiting_otp','verifying')"
            ),
            {"u": user_id},
        )
    ).first()
    return _req(row) if row else None


async def held_requests_for_user(conn: AsyncConnection, user_id: int) -> list[Request]:
    rows = await conn.execute(
        text(
            f"SELECT {_REQ_COLS} FROM hamoon.registration_requests WHERE user_id = :u AND status IN "
            "('submission_unknown','verification_unknown','needs_review','withdrawn') ORDER BY created_at"
        ),
        {"u": user_id},
    )
    return [_req(r) for r in rows]


_UPDATABLE = frozenset(
    {
        "status", "hold_reason", "close_reason", "mobile_enc", "city_name", "usage_type",
        "verify_call_count", "verify_not_sent_count", "bot_unclassified_verify_rejections",
        "last_http_status", "submit_http_timeout_applied", "pending_margin_applied", "submitted_at",
        "server_expires_at", "inflight_started_at", "access_confirmed_at", "verified_at",
        "user_withdrew_at", "closed_at", "last_activity_at",
    }
)


async def update_request(conn: AsyncConnection, request_id: int, **cols: Any) -> None:
    unknown = set(cols) - _UPDATABLE
    if unknown:
        raise ValueError(f"not updatable: {sorted(unknown)}")
    assignments = ", ".join(f"{c} = :{c}" for c in cols)
    await conn.execute(
        text(f"UPDATE hamoon.registration_requests SET {assignments} WHERE id = :_id"),
        {**cols, "_id": request_id},
    )


async def stale_inflight_ids(conn: AsyncConnection, older_than: timedelta) -> list[int]:
    rows = await conn.execute(
        text(
            "SELECT id FROM hamoon.registration_requests WHERE status IN ('submitting','verifying') "
            "AND inflight_started_at < pg_catalog.clock_timestamp() - CAST(:age AS interval) ORDER BY id"
        ),
        {"age": older_than},
    )
    return [r.id for r in rows]


async def expired_ids(conn: AsyncConnection) -> list[int]:
    rows = await conn.execute(
        text(
            "SELECT id FROM hamoon.registration_requests "
            "WHERE status IN ('awaiting_access_confirmation','awaiting_otp','withdrawn') "
            "AND server_expires_at < pg_catalog.clock_timestamp() ORDER BY id"
        )
    )
    return [r.id for r in rows]


async def consent_timeout_ids(conn: AsyncConnection, older_than: timedelta) -> list[int]:
    rows = await conn.execute(
        text(
            "SELECT id FROM hamoon.registration_requests WHERE status = 'awaiting_consent' "
            "AND last_activity_at < pg_catalog.clock_timestamp() - CAST(:age AS interval) ORDER BY id"
        ),
        {"age": older_than},
    )
    return [r.id for r in rows]


# ---------------------------------------------------------------- review cases


async def open_review_case(conn: AsyncConnection, request_id: int, status: str, hold_reason: str) -> None:
    await conn.execute(
        text(
            "INSERT INTO hamoon.review_cases (request_id, opened_status, opened_hold_reason) "
            "VALUES (:r, :s, :h)"
        ),
        {"r": request_id, "s": status, "h": hold_reason},
    )


# ---------------------------------------------------------------- subscriptions


async def insert_subscription(
    conn: AsyncConnection,
    *,
    public_id: uuid.UUID,
    keyno_hmac: bytes,
    keyno_hmac_key_version: int,
    keyno_enc: bytes,
    owner_user_id: int,
    origin_request_id: int,
    karvar_state_at: datetime,
    city_name: str | None,
    usage_type: str | None,
) -> int:
    row = (
        await conn.execute(
            text(
                """
                INSERT INTO hamoon.subscriptions
                  (public_id, keyno_hmac, keyno_hmac_key_version, keyno_enc, owner_user_id,
                   origin_request_id, karvar_state_at, city_name, usage_type)
                VALUES (:p, :h, :hv, :e, :o, :r, :at, :c, :ut)
                RETURNING id
                """
            ),
            {
                "p": public_id, "h": keyno_hmac, "hv": keyno_hmac_key_version, "e": keyno_enc,
                "o": owner_user_id, "r": origin_request_id, "at": karvar_state_at, "c": city_name,
                "ut": usage_type,
            },
        )
    ).one()
    return row.id


async def subscription_owner(conn: AsyncConnection, keyno_hmac: bytes) -> int | None:
    row = (
        await conn.execute(
            text("SELECT owner_user_id FROM hamoon.subscriptions WHERE keyno_hmac = :h"), {"h": keyno_hmac}
        )
    ).first()
    return row.owner_user_id if row else None


@dataclass(slots=True)
class SubscriptionRow:
    public_id: uuid.UUID
    keyno_enc: bytes
    city_name: str | None
    usage_type: str | None
    created_at: datetime


async def list_subscriptions(conn: AsyncConnection, user_id: int) -> list[SubscriptionRow]:
    rows = await conn.execute(
        text(
            "SELECT public_id, keyno_enc, city_name, usage_type, created_at FROM hamoon.subscriptions "
            "WHERE owner_user_id = :u AND listing_state = 'listed' ORDER BY created_at"
        ),
        {"u": user_id},
    )
    return [SubscriptionRow(r.public_id, bytes(r.keyno_enc), r.city_name, r.usage_type, r.created_at) for r in rows]


# ---------------------------------------------------------------- API calls


async def insert_api_call(conn: AsyncConnection, rec: CallRecord, request_id: int | None) -> None:
    if not rec.attempted:
        return
    await conn.execute(
        text(
            """
            INSERT INTO hamoon.karvar_api_calls
              (request_id, endpoint, transport_phase, outcome_class, exception_class, http_status,
               content_type_class, body_size_bucket, json_shape, json_top_level_keys,
               json_unlisted_key_count, latency_ms, correlation_id, started_at, finished_at)
            VALUES
              (:r, :e, :tp, :oc, :ex, :hs, :ct, :sz, :js, :keys, :unl, :lat, :cid, :st, :fin)
            """
        ),
        {
            "r": request_id if rec.endpoint != "login" else None,
            "e": str(rec.endpoint),
            "tp": str(rec.transport_phase),
            "oc": str(rec.outcome_class),
            "ex": rec.exception_class,
            "hs": rec.http_status,
            "ct": rec.content_type_class,
            "sz": rec.body_size_bucket,
            "js": rec.json_shape,
            "keys": rec.json_top_level_keys,
            "unl": rec.json_unlisted_key_count,
            "lat": min(max(rec.latency_ms, 0), 600000),
            "cid": rec.correlation_id,
            "st": rec.started_at,
            "fin": rec.finished_at or rec.started_at,
        },
    )


# ---------------------------------------------------------------- worker runs


async def start_worker_run(conn: AsyncConnection, job: str, stale_after: timedelta) -> int | None:
    """Returns a run id, or None if another instance of the job is running."""
    await conn.execute(
        text(
            "UPDATE hamoon.worker_runs SET status = 'failed', finished_at = pg_catalog.clock_timestamp(), "
            "error_class = 'StaleRun' WHERE job = :j AND status = 'running' "
            "AND started_at < pg_catalog.clock_timestamp() - CAST(:age AS interval)"
        ),
        {"j": job, "age": stale_after},
    )
    row = (
        await conn.execute(
            text(
                "INSERT INTO hamoon.worker_runs (job) VALUES (:j) "
                "ON CONFLICT (job) WHERE status = 'running' DO NOTHING RETURNING id"
            ),
            {"j": job},
        )
    ).first()
    return row.id if row else None


async def finish_worker_run(
    conn: AsyncConnection, run_id: int, *, checked: int, succeeded: int, failed: int, error_class: str | None
) -> None:
    await conn.execute(
        text(
            "UPDATE hamoon.worker_runs SET status = :s, finished_at = pg_catalog.clock_timestamp(), "
            "checked_count = :c, succeeded_count = :ok, failed_count = :f, error_class = :e WHERE id = :i"
        ),
        {
            "s": "failed" if error_class else "succeeded", "c": checked, "ok": succeeded, "f": failed,
            "e": error_class, "i": run_id,
        },
    )
