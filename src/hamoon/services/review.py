"""Review queue and two-admin resolutions.

* Support/Admin/Owner may **propose** a resolution with official, encrypted evidence
  (web or admin bot).
* Only a *different* Admin/Owner may **approve or reject**, with an MFA session: a web
  session, or (0012) a single-use Telegram step-up session opened by a TOTP code in the
  decision transaction itself. The database enforces the same rules (0010 + 0012).
* Approval closes the request in the same transaction (and creates the subscription
  for a confirmed activation). Proposals expire after 7 days (worker).
* Full keyno / evidence references / notes are only shown with
  ``requests.view_sensitive`` and every reveal is audited.
"""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy import text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncEngine

from hamoon.audit.writer import Actor, write_event
from hamoon.core import crypto
from hamoon.core.normalize import InvalidInput, normalize_keyno
from hamoon.repositories import admins as arepo
from hamoon.repositories import reviews as repo
from hamoon.repositories import store
from hamoon.services import auth
from hamoon.services.admin import AdminContext, Forbidden, Invalid, NotFound, admin_tx
from hamoon.services.permissions import Permission, has
from hamoon.services.states import (
    EVIDENCE_TYPES,
    OUTCOMES_BY_REVIEW_STATUS,
    RESOLUTION_TARGETS,
    REVIEW,
    ResolutionOutcome,
    Status,
)

log = logging.getLogger("hamoon.review")
_STALE_RUN_AFTER = timedelta(minutes=10)
# Data sealed with another key ring (e.g. test data): reported, never a crash.
UNDECRYPTABLE = "encrypted with a different key ring (cannot be decrypted with the configured keys)"
UNDECRYPTABLE_MASK = "[رمزگشایی ممکن نیست]"


def _now() -> datetime:
    return datetime.now(UTC)


def mask_keyno(keyno: str) -> str:
    return "•" * max(len(keyno) - 4, 0) + keyno[-4:]


def _clean_reference(value: str) -> str:
    value = (value or "").strip()
    if not value or "\n" in value or "\r" in value or len(value.encode("utf-8")) > crypto.REFERENCE_MAX_BYTES:
        raise Invalid(f"reference number must be 1-{crypto.REFERENCE_MAX_BYTES} bytes on one line")
    return value


def _clean_note(value: str) -> str:
    value = (value or "").strip()
    if not value or len(value.encode("utf-8")) > crypto.NOTE_MAX_BYTES:
        raise Invalid(f"reason must be 1-{crypto.NOTE_MAX_BYTES} bytes")
    return value


@dataclass(slots=True)
class CaseView:
    case: repo.Case
    masked_keyno: str
    resolutions: list[repo.Resolution]
    allowed_outcomes: list[str]
    has_subscription: bool


@dataclass(slots=True)
class ResolutionDetail:
    resolution: repo.Resolution
    note: str
    evidence: list[tuple[str, str, str, datetime]]  # type, reference, added_by, added_at


@dataclass(slots=True)
class SearchResult:
    masked_keyno: str
    has_subscription: bool
    requests: list[repo.RequestSummary]


@dataclass(slots=True)
class PendingView:
    resolution: repo.Resolution
    request_public_id: uuid.UUID
    request_status: str
    masked_keyno: str
    evidence_types: list[str]
    can_decide: bool
    blocker: str | None  # role | closed | own_proposal | expired | own_request | no_telegram
    totp_ready: bool


# Telegram TOTP attempts: 5 per admin per minute, 30 per minute process-wide (the persistent
# lockout - 5 wrong codes -> 15 minutes - applies on top).
TOTP_RATE_PER_ADMIN = (5, 60.0)
TOTP_RATE_GLOBAL = (30, 60.0)


class ReviewService:
    def __init__(self, engine: AsyncEngine, keys: crypto.Crypto, admin_ring: crypto.KeyRing) -> None:
        self._engine = engine
        self._keys = keys
        self._ring = admin_ring
        self._limiter = auth.SlidingWindowLimiter(*TOTP_RATE_PER_ADMIN)
        self._global_limiter = auth.SlidingWindowLimiter(*TOTP_RATE_GLOBAL)

    # -- helpers -------------------------------------------------------------------------------

    def _keyno(self, case: repo.Case) -> str:
        try:
            return crypto.decode_keyno(
                crypto.open_envelope(self._keys.keyno_enc, crypto.REQUEST_KEYNO, case.request_public_id,
                                     case.keyno_enc)
            )
        except crypto.EnvelopeError:
            log.error("keyno envelope cannot be opened with the configured keys")
            raise Invalid(UNDECRYPTABLE) from None

    def _masked(self, case: repo.Case) -> str:
        try:
            return mask_keyno(self._keyno(case))
        except Invalid:
            return UNDECRYPTABLE_MASK

    @staticmethod
    def allowed_outcomes(case: repo.Case) -> list[str]:
        if case.status not in {s.value for s in REVIEW}:
            return []
        outs = OUTCOMES_BY_REVIEW_STATUS[Status(case.status)]
        result = []
        for o in sorted(outs, key=str):
            if o is ResolutionOutcome.ACTIVATION_CONFIRMED and case.verify_call_count < 1:
                continue
            result.append(str(o))
        return result

    async def _requester_conflict(self, conn, actor: arepo.Admin, case: repo.Case) -> bool:
        if actor.telegram_id is None:
            return False
        tg = (await conn.execute(text("SELECT telegram_id FROM hamoon.users WHERE id = :u"),
                                 {"u": case.user_id})).scalar_one_or_none()
        return tg is not None and tg == actor.telegram_id

    async def _sensitive(self, conn, ctx: AdminContext, actor: arepo.Admin, case: repo.Case, field: str) -> None:
        await write_event(conn, "review.sensitive_viewed", actor=Actor.admin(actor.id), severity="warning",
                          correlation_id=ctx.cid, subject_user_id=case.user_id, request_id=case.request_id,
                          source=ctx.source, metadata={"sensitive_field": field})

    # -- read -----------------------------------------------------------------------------------

    async def queue(self, ctx: AdminContext, limit: int = 50) -> list[repo.QueueItem]:
        async with admin_tx(self._engine, ctx, Permission.REVIEW_VIEW) as (conn, _):
            return await repo.queue(conn, min(max(limit, 1), 200))

    async def recent_requests(self, ctx: AdminContext, limit: int = 30) -> list[repo.RequestSummary]:
        async with admin_tx(self._engine, ctx, Permission.REQUESTS_VIEW) as (conn, _):
            return await repo.recent_requests(conn, min(max(limit, 1), 200))

    async def case_view(self, ctx: AdminContext, request_public_id: uuid.UUID) -> CaseView:
        async with admin_tx(self._engine, ctx, Permission.REQUESTS_VIEW) as (conn, actor):
            case = await repo.case(conn, request_public_id)
            if case is None:
                raise NotFound("request not found")
            resolutions = []
            if has(actor.role, Permission.REVIEW_VIEW):
                resolutions = await repo.resolutions_for(conn, case.request_id)
            has_sub = await repo.subscription_exists(conn, case.keyno_hmac)
            return CaseView(case, self._masked(case), resolutions, self.allowed_outcomes(case), has_sub)

    async def reveal_keyno(self, ctx: AdminContext, request_public_id: uuid.UUID) -> str:
        async with admin_tx(self._engine, ctx, Permission.REQUESTS_VIEW_SENSITIVE) as (conn, actor):
            case = await repo.case(conn, request_public_id)
            if case is None:
                raise NotFound("request not found")
            await self._sensitive(conn, ctx, actor, case, "keyno")
            return self._keyno(case)

    async def resolution_detail(self, ctx: AdminContext, resolution_public_id: uuid.UUID) -> ResolutionDetail:
        async with admin_tx(self._engine, ctx, Permission.REQUESTS_VIEW_SENSITIVE) as (conn, actor):
            res = await repo.resolution(conn, resolution_public_id)
            if res is None:
                raise NotFound("resolution not found")
            case = await repo.case_by_request_id(conn, res.request_id)
            try:
                note = crypto.decode_text(
                    crypto.open_envelope(self._ring, crypto.RESOLUTION_NOTE, res.public_id, res.note_enc)
                )
                evidence = [
                    (e.evidence_type,
                     crypto.decode_text(crypto.open_envelope(self._ring, crypto.EVIDENCE_REFERENCE, res.public_id,
                                                             e.reference_enc)),
                     e.added_by_name, e.added_at)
                    for e in await repo.evidence_for(conn, res.id)
                ]
            except crypto.EnvelopeError:
                log.error("review envelope cannot be opened with the configured keys")
                raise Invalid(UNDECRYPTABLE) from None
            await self._sensitive(conn, ctx, actor, case, "resolution_note")
            await self._sensitive(conn, ctx, actor, case, "evidence_reference")
            return ResolutionDetail(res, note, evidence)

    async def search(self, ctx: AdminContext, raw_keyno: str) -> SearchResult:
        try:
            keyno = normalize_keyno(raw_keyno)
        except InvalidInput as exc:
            raise Invalid(exc.code) from None
        digest, _ = crypto.keyno_hmac(self._keys.privacy_hmac, keyno)
        async with admin_tx(self._engine, ctx, Permission.REQUESTS_VIEW) as (conn, _):
            return SearchResult(mask_keyno(keyno), await repo.subscription_exists(conn, digest),
                                await repo.requests_by_keyno_hmac(conn, digest))

    # -- propose / withdraw ---------------------------------------------------------------------

    async def propose(
        self, ctx: AdminContext, request_public_id: uuid.UUID, *, outcome: str, note: str,
        evidence: list[tuple[str, str]],
    ) -> uuid.UUID:
        if ctx.source not in ("web", "admin_bot"):
            raise Forbidden(Permission.REVIEW_PROPOSE, "source")
        try:
            outcome_e = ResolutionOutcome(outcome)
        except ValueError:
            raise Invalid("unknown outcome") from None
        note = _clean_note(note)
        if not evidence:
            raise Invalid("at least one official evidence reference is required")
        cleaned = []
        for etype, ref in evidence:
            if etype not in EVIDENCE_TYPES:
                raise Invalid("unknown evidence type")
            cleaned.append((etype, _clean_reference(ref)))
        public_id = uuid.uuid4()
        async with admin_tx(self._engine, ctx, Permission.REVIEW_PROPOSE) as (conn, actor):
            case = await repo.case(conn, request_public_id, lock=True)  # lock order: request first
            if case is None:
                raise NotFound("request not found")
            if str(outcome_e) not in self.allowed_outcomes(case):
                raise Invalid("this outcome is not possible for the request")
            target, _ = RESOLUTION_TARGETS[outcome_e]
            if target is Status.EXPIRED and (case.server_expires_at is None or _now() < case.server_expires_at):
                raise Invalid("the Karvar pending window has not elapsed yet")
            if await self._requester_conflict(conn, actor, case):
                raise Forbidden(Permission.REVIEW_PROPOSE, "own request")
            note_enc = crypto.seal(self._ring, crypto.RESOLUTION_NOTE, public_id,
                                   crypto.encode_text(note, crypto.NOTE_MAX_BYTES))
            try:
                res_id = await repo.insert_resolution(conn, public_id=public_id, request_id=case.request_id,
                                                      outcome=str(outcome_e), note_enc=note_enc,
                                                      proposed_by=actor.id, source=ctx.source)
            except IntegrityError as exc:  # unique pending proposal per request
                if "uq_rr_one_pending" in str(exc.orig):
                    raise Invalid("an open proposal already exists for this request") from None
                raise
            await write_event(conn, "review.resolution_proposed", actor=Actor.admin(actor.id), correlation_id=ctx.cid,
                              subject_user_id=case.user_id, request_id=case.request_id, source=ctx.source,
                              metadata={"resolution_id": res_id, "resolution_outcome": str(outcome_e)})
            for etype, ref in cleaned:
                ref_enc = crypto.seal(self._ring, crypto.EVIDENCE_REFERENCE, public_id,
                                      crypto.encode_text(ref, crypto.REFERENCE_MAX_BYTES))
                await repo.insert_evidence(conn, resolution_id=res_id, evidence_type=etype, reference_enc=ref_enc,
                                           added_by=actor.id)
                await write_event(conn, "review.evidence_added", actor=Actor.admin(actor.id), correlation_id=ctx.cid,
                                  subject_user_id=case.user_id, request_id=case.request_id, source=ctx.source,
                                  metadata={"resolution_id": res_id, "evidence_type": etype})
        return public_id

    async def withdraw(self, ctx: AdminContext, resolution_public_id: uuid.UUID) -> None:
        async with admin_tx(self._engine, ctx, Permission.REVIEW_PROPOSE) as (conn, actor):
            res = await repo.resolution(conn, resolution_public_id)
            if res is None:
                raise NotFound("resolution not found")
            if res.proposed_by_admin_id != actor.id:
                raise Forbidden(Permission.REVIEW_PROPOSE, "not the proposer")
            case = await repo.case_by_request_id(conn, res.request_id, lock=True)
            if await repo.lock_resolution(conn, res.id) != "pending":
                raise Invalid("proposal is no longer open")
            await repo.close_resolution(conn, res.id, "withdrawn")
            await write_event(conn, "review.resolution_withdrawn", actor=Actor.admin(actor.id), correlation_id=ctx.cid,
                              subject_user_id=case.user_id, request_id=case.request_id, source=ctx.source,
                              metadata={"resolution_id": res.id})

    # -- pending proposals (decision queue) -------------------------------------------------------

    async def pending(self, ctx: AdminContext, page: int = 0, page_size: int = 8):
        async with admin_tx(self._engine, ctx, Permission.REVIEW_VIEW) as (conn, _):
            rows, total = await repo.pending_page(conn, max(page, 0) * page_size, page_size)
            return rows, total

    async def pending_view(self, ctx: AdminContext, resolution_public_id: uuid.UUID) -> PendingView:
        async with admin_tx(self._engine, ctx, Permission.REVIEW_VIEW) as (conn, actor):
            res = await repo.resolution(conn, resolution_public_id)
            if res is None:
                raise NotFound("resolution not found")
            case = await repo.case_by_request_id(conn, res.request_id)
            evidence_types = [e.evidence_type for e in await repo.evidence_for(conn, res.id)]
            reason = await self._decision_blocker(conn, actor, res, case)
            creds = await arepo.credentials(conn, actor.id)
            totp_ready = creds is not None and creds.totp_confirmed_at is not None
            return PendingView(res, case.request_public_id, case.status, self._masked(case), evidence_types,
                               reason is None, reason, totp_ready)

    async def _decision_blocker(self, conn, actor: arepo.Admin, res: repo.Resolution, case: repo.Case) -> str | None:
        """Why ``actor`` cannot decide now (None = may decide). Display hint only: _decide and
        the database re-check every rule."""
        if not has(actor.role, Permission.REVIEW_DECIDE):
            return "role"
        if res.state != "pending":
            return "closed"
        if res.proposed_by_admin_id == actor.id:
            return "own_proposal"
        if _now() >= res.expires_at:
            return "expired"
        if await self._requester_conflict(conn, actor, case):
            return "own_request"
        if actor.telegram_id is None:
            return "no_telegram"
        return None

    # -- decide (second admin, MFA session: web or single-use Telegram TOTP step-up) ------------

    async def decide(self, ctx: AdminContext, resolution_public_id: uuid.UUID, *, approve: bool) -> Status | None:
        """Web channel (MFA web session). Returns the request's new status when approved."""
        if ctx.source != "web" or ctx.session_id is None:
            raise Forbidden(Permission.REVIEW_DECIDE, "web MFA session required")
        async with admin_tx(self._engine, ctx, Permission.REVIEW_DECIDE) as (conn, actor):
            return await self._decide(conn, ctx, actor, resolution_public_id, approve, "web", ctx.session_id)

    async def decide_via_telegram(
        self, ctx: AdminContext, resolution_public_id: uuid.UUID, *, approve: bool, code: str, telegram_id: int
    ) -> Status | None:
        """One atomic transaction: verify + consume the TOTP step, open a single-use MFA session
        bound to this Telegram id, decide, revoke the session. Any failure rolls everything back
        (the step stays unconsumed); a wrong code is then counted in a separate transaction."""
        if ctx.source != "admin_bot":
            raise Forbidden(Permission.REVIEW_DECIDE, "Telegram channel required")
        if not self._limiter.allow(ctx.admin_id) or not self._global_limiter.allow("*"):
            await auth.record_totp_failure(self._engine, ctx.admin_id, "rate_limited", counted=False)
            raise auth.TotpRejected("rate_limited", counted=False)
        try:
            async with admin_tx(self._engine, ctx, Permission.REVIEW_DECIDE) as (conn, actor):
                if actor.telegram_id is None or actor.telegram_id != telegram_id:
                    raise Forbidden(Permission.REVIEW_DECIDE, "Telegram identity mismatch")
                step = await auth.consume_totp(conn, self._ring, actor, code)
                session_id = await auth.open_bot_session(conn, actor, telegram_id, step)
                status = await self._decide(conn, ctx, actor, resolution_public_id, approve, "admin_bot", session_id)
                await arepo.revoke_session(conn, session_id, "single_use")
                return status
        except auth.TotpRejected as exc:
            if exc.reason != "rate_limited":
                locked = await auth.record_totp_failure(self._engine, ctx.admin_id, exc.reason, counted=exc.counted)
                if locked:
                    raise auth.TotpRejected("locked", counted=False) from None
            raise

    async def _decide(self, conn, ctx: AdminContext, actor: arepo.Admin, resolution_public_id: uuid.UUID,
                      approve: bool, source: str, session_id: int) -> Status | None:
        res = await repo.resolution(conn, resolution_public_id)
        if res is None:
            raise NotFound("resolution not found")
        if res.proposed_by_admin_id == actor.id:
            raise Forbidden(Permission.REVIEW_DECIDE, "the proposer cannot decide")
        case = await repo.case_by_request_id(conn, res.request_id, lock=True)
        if await repo.lock_resolution(conn, res.id) != "pending":
            raise Invalid("proposal is no longer open")
        if _now() >= res.expires_at:
            raise Invalid("proposal has expired")
        if await self._requester_conflict(conn, actor, case):
            raise Forbidden(Permission.REVIEW_DECIDE, "own request")
        if not approve:
            await repo.close_resolution(conn, res.id, "rejected", decided_by=actor.id, decided_source=source,
                                        decided_session_id=session_id)
            await write_event(conn, "review.resolution_rejected", actor=Actor.admin(actor.id),
                              correlation_id=ctx.cid, subject_user_id=case.user_id, request_id=case.request_id,
                              source=source, metadata={"resolution_id": res.id})
            return None
        if case.status not in {s.value for s in REVIEW}:
            raise Invalid("request is no longer in review")
        target, close = RESOLUTION_TARGETS[ResolutionOutcome(res.outcome)]
        if target is Status.EXPIRED and _now() < case.server_expires_at:
            raise Invalid("the Karvar pending window has not elapsed yet")
        await repo.close_resolution(conn, res.id, "approved", decided_by=actor.id, decided_source=source,
                                    decided_session_id=session_id)
        await write_event(conn, "review.resolution_approved", actor=Actor.admin(actor.id), severity="warning",
                          correlation_id=ctx.cid, subject_user_id=case.user_id, request_id=case.request_id,
                          source=source, metadata={"resolution_id": res.id, "resolution_outcome": res.outcome})
        now = _now()
        cols: dict = {"status": str(target), "hold_reason": None, "close_reason": str(close), "closed_at": now,
                      "last_activity_at": now}
        if target is Status.VERIFIED:
            cols["verified_at"] = now
        await store.update_request(conn, case.request_id, **cols)
        await write_event(conn, "registration.status_changed", actor=Actor.admin(actor.id),
                          correlation_id=ctx.cid, subject_user_id=case.user_id, request_id=case.request_id,
                          source=source, metadata={"from_status": case.status, "to_status": str(target),
                                                   "close_reason": str(close)})
        if target is Status.VERIFIED:
            sub_id = uuid.uuid4()
            await repo.insert_review_subscription(
                conn, public_id=sub_id, keyno_hmac=case.keyno_hmac,
                keyno_hmac_key_version=case.keyno_hmac_key_version,
                keyno_enc=crypto.seal(self._keys.keyno_enc, crypto.SUBSCRIPTION_KEYNO, sub_id,
                                      crypto.encode_keyno(self._keyno(case))),
                owner_user_id=case.user_id, origin_request_id=case.request_id, origin_resolution_id=res.id,
                city_name=case.city_name, usage_type=case.usage_type,
            )
        return target


# -- worker job ------------------------------------------------------------------------------------


async def expire_overdue_proposals(engine: AsyncEngine) -> dict[str, int] | None:
    """Idle polls record nothing; runs that find overdue proposals are fully recorded."""
    async with engine.begin() as conn:
        if not await repo.overdue_pending(conn, limit=1):
            return {"checked": 0, "succeeded": 0, "failed": 0}
    cid = uuid.uuid4()
    async with engine.begin() as conn:
        run_id = await store.start_worker_run(conn, "review_expiry", _STALE_RUN_AFTER)
    if run_id is None:
        return None
    checked = succeeded = failed = 0
    error: str | None = None
    try:
        async with engine.begin() as conn:
            overdue = await repo.overdue_pending(conn)
        for res_id, request_id in overdue:
            checked += 1
            try:
                async with engine.begin() as conn:
                    await arepo.set_actor(conn, None)
                    case = await repo.case_by_request_id(conn, request_id, lock=True)
                    if await repo.lock_resolution(conn, res_id) != "pending":
                        continue
                    await repo.close_resolution(conn, res_id, "expired")
                    await write_event(conn, "review.resolution_expired", actor=Actor.system(), correlation_id=cid,
                                      subject_user_id=case.user_id, request_id=request_id, source="worker",
                                      metadata={"resolution_id": res_id})
                succeeded += 1
            except Exception as exc:  # noqa: BLE001 - one bad row must not stop the job
                failed += 1
                log.error("proposal expiry failed: %s", type(exc).__name__)
    except Exception as exc:  # noqa: BLE001
        error = type(exc).__name__
    async with engine.begin() as conn:
        await store.finish_worker_run(conn, run_id, checked=checked, succeeded=succeeded, failed=failed,
                                      error_class=error)
        await write_event(conn, "system.worker_run", actor=Actor.system(), correlation_id=cid, source="worker",
                          metadata={"job": "review_expiry", "checked": checked, "succeeded": succeeded,
                                    "failed": failed})
    return {"checked": checked, "succeeded": succeeded, "failed": failed}
