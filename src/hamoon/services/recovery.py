"""In-bot recovery job (test phase; a separate worker comes later).

Only *re-classifies* local state — it never calls Karvar and never retries
submit-key or verify-otp:
* stale in-flight rows   -> submission_unknown / verification_unknown
* pending window elapsed -> expired / cancelled (or needs_review under D-15)
* consent inactivity     -> cancelled (only before anything was sent)
* review states are never touched.

Each item is handled in its own transaction with ``FOR UPDATE SKIP LOCKED``
and a re-check of the current status, so concurrent runs cannot double-process.
"""

from __future__ import annotations

import logging
import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from hamoon.audit.writer import Actor, write_event
from hamoon.core.config import KarvarSettings
from hamoon.repositories import store
from hamoon.services import decisions
from hamoon.services.states import CONSENT_INACTIVITY_MINUTES, MOBILE_PRESENT, REVIEW, Status

log = logging.getLogger("hamoon.recovery")

_STALE_RUN_AFTER = timedelta(minutes=30)
_INFLIGHT_GRACE = timedelta(minutes=2)


async def _apply(engine: AsyncEngine, request_id: int, kind: str, cid: uuid.UUID) -> bool:
    async with engine.begin() as conn:
        row = (
            await conn.execute(
                text("SELECT id FROM hamoon.registration_requests WHERE id = :i FOR UPDATE SKIP LOCKED"),
                {"i": request_id},
            )
        ).first()
        if row is None:
            return False  # someone else is working on it
        req = await store.lock_request(conn, request_id)
        status = Status(req.status)
        now = datetime.now(UTC)
        if kind == "stale":
            decision = decisions.decide_stale(status)
        elif kind == "expiry":
            if req.server_expires_at is None or req.server_expires_at >= now:
                return False
            decision = decisions.decide_expiry(status, req.bot_unclassified_verify_rejections)
        else:  # consent timeout
            decision = (
                decisions.Decision(Status.CANCELLED, close_reason=decisions.CloseReason.CONSENT_INACTIVITY_TIMEOUT)
                if status is Status.AWAITING_CONSENT
                else None
            )
        if decision is None:
            return False  # state changed since selection
        cols: dict = {"status": str(decision.to_status)}
        if status in (Status.SUBMITTING, Status.VERIFYING):
            cols["inflight_started_at"] = None
        if status in MOBILE_PRESENT and decision.to_status not in MOBILE_PRESENT:
            cols["mobile_enc"] = None
        if decision.hold_reason:
            cols["hold_reason"] = str(decision.hold_reason)
        if decision.close_reason:
            cols["close_reason"] = str(decision.close_reason)
            cols["closed_at"] = now
        await store.update_request(conn, req.id, **cols)
        await write_event(
            conn,
            "registration.status_changed",
            actor=Actor.system(),
            correlation_id=cid,
            subject_user_id=req.user_id,
            request_id=req.id,
            source="worker",
            metadata={
                "from_status": str(status),
                "to_status": str(decision.to_status),
                "hold_reason": decision.hold_reason and str(decision.hold_reason),
                "close_reason": decision.close_reason and str(decision.close_reason),
            },
        )
        if decision.to_status in REVIEW:
            await store.open_review_case(conn, req.id, str(decision.to_status), str(decision.hold_reason))
            await write_event(
                conn, "review.case_opened", actor=Actor.system(), severity="warning", correlation_id=cid,
                subject_user_id=req.user_id, request_id=req.id, source="worker",
                metadata={"to_status": str(decision.to_status), "hold_reason": str(decision.hold_reason)},
            )
        await store.reset_session_if_pointing(conn, req.id)
        return True


IDLE = {"checked": 0, "succeeded": 0, "failed": 0}


async def _recovery_candidates(engine: AsyncEngine, karvar_settings: KarvarSettings):
    async with engine.begin() as conn:
        stale = await store.stale_inflight_ids(
            conn, timedelta(seconds=karvar_settings.total_timeout_s) + _INFLIGHT_GRACE
        )
        expired = await store.expired_ids(conn)
        consent = await store.consent_timeout_ids(conn, timedelta(minutes=CONSENT_INACTIVITY_MINUTES))
    return stale, expired, consent


async def run_recovery(engine: AsyncEngine, karvar_settings: KarvarSettings) -> dict[str, int] | None:
    """Idle polls (nothing to do) record nothing: no worker_runs row, no audit event.
    Every run that finds work is recorded (worker_runs + system.worker_run), including failures."""
    stale, expired, consent = await _recovery_candidates(engine, karvar_settings)
    if not (stale or expired or consent):
        return dict(IDLE)
    cid = uuid.uuid4()
    async with engine.begin() as conn:
        run_id = await store.start_worker_run(conn, "recovery", _STALE_RUN_AFTER)
    if run_id is None:
        return None  # another instance is running
    checked = succeeded = failed = 0
    error: str | None = None
    try:
        # re-read inside the run (another worker may have handled some items meanwhile)
        stale, expired, consent = await _recovery_candidates(engine, karvar_settings)
        for kind, ids in (("stale", stale), ("expiry", expired), ("consent", consent)):
            for request_id in ids:
                checked += 1
                try:
                    if await _apply(engine, request_id, kind, cid):
                        succeeded += 1
                except Exception as exc:  # one bad row must not stop the run
                    failed += 1
                    log.error("recovery %s failed for request %s: %s", kind, request_id, type(exc).__name__)
    except Exception as exc:
        error = type(exc).__name__
        log.error("recovery run failed: %s", error)
    async with engine.begin() as conn:
        await store.finish_worker_run(
            conn, run_id, checked=checked, succeeded=succeeded, failed=failed, error_class=error
        )
        await write_event(
            conn, "system.worker_run", actor=Actor.system(), correlation_id=cid, source="worker",
            metadata={"job": "recovery", "checked": checked, "succeeded": succeeded, "failed": failed},
        )
    return {"checked": checked, "succeeded": succeeded, "failed": failed}


async def ensure_partitions(engine: AsyncEngine) -> int:
    async with engine.begin() as conn:
        return (await conn.execute(text("SELECT hamoon.audit_ensure_partitions(3::smallint)"))).scalar_one()
