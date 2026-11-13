"""Registration service: the only place that combines DB state and Karvar calls.

Telegram-independent. Every DB step is one transaction; Karvar is called
*between* transactions, after the in-flight state has been committed, so a
crash mid-call leaves a ``submitting``/``verifying`` row that recovery turns
into ``submission_unknown``/``verification_unknown`` — never into a retry.
"""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from enum import StrEnum

from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from hamoon.audit.writer import Actor, write_event
from hamoon.core import crypto
from hamoon.core.config import KarvarSettings
from hamoon.core.normalize import InvalidInput, normalize_keyno, normalize_otp
from hamoon.karvar.client import KarvarClient
from hamoon.karvar.outcomes import CallRecord, Endpoint
from hamoon.repositories import store
from hamoon.services import decisions
from hamoon.services.states import (
    MOBILE_PRESENT,
    PENDING_WINDOW_DAYS,
    REVIEW,
    UNCLASSIFIED_VERIFY_LIMIT,
    Status,
)

log = logging.getLogger("hamoon.registration")


class Result(StrEnum):
    OK = "ok"
    CONSENT_REQUIRED = "consent_required"
    CONSENT_UNAVAILABLE = "consent_unavailable"
    ALREADY_IN_PROGRESS = "already_in_progress"
    INVALID_INPUT = "invalid_input"
    ALREADY_OWNED = "already_owned"
    OWNED_BY_OTHER = "owned_by_other"
    KEYNO_LOCKED = "keyno_locked"
    WRONG_STATE = "wrong_state"
    BUSY = "busy"
    STAGE_DISABLED = "stage_disabled"  # live-test interlock: the Karvar call is not enabled yet


@dataclass(slots=True)
class Outcome:
    result: Result
    status: Status | None = None
    hold_reason: str | None = None
    detail: str | None = None  # safe code (e.g. InvalidInput.code), never user data
    remaining_attempts: int | None = None
    request_public_id: uuid.UUID | None = None
    consent_text: str | None = field(default=None, repr=False)


def _now() -> datetime:
    return datetime.now(UTC)


def _status_meta(src: Status | str, dst: Status | str, *, hold=None, close=None, k=None) -> dict:
    meta = {"from_status": str(src), "to_status": str(dst), "hold_reason": hold, "close_reason": close}
    if k is not None:
        meta.update(unclassified_count=k, limit_value=UNCLASSIFIED_VERIFY_LIMIT, limit_source="bot_internal_policy")
    return meta



class RegistrationService:
    def __init__(
        self,
        engine: AsyncEngine,
        keys: crypto.Crypto,
        karvar: KarvarClient,
        karvar_settings: KarvarSettings,
        consent_version: str,
    ) -> None:
        self._engine = engine
        self._keys = keys
        self._karvar = karvar
        self._ks = karvar_settings
        self._consent_version = consent_version

    # ------------------------------------------------------------ helpers

    async def _audit_status(
        self, conn: AsyncConnection, req: store.Request, src, dst, cid, *, hold=None, close=None, k=None,
        actor: Actor | None = None, source: str = "bot",
    ) -> None:
        await write_event(
            conn,
            "registration.status_changed",
            actor=actor or Actor.user(req.user_id),
            correlation_id=cid,
            subject_user_id=req.user_id,
            request_id=req.id,
            source=source,
            metadata=_status_meta(src, dst, hold=hold, close=close, k=k),
        )

    async def _audit_calls(self, conn, calls: list[CallRecord], req: store.Request, cid) -> None:
        for call in calls:
            if call is None or not call.attempted:
                continue
            await store.insert_api_call(conn, call, req.id)
            await write_event(
                conn,
                "karvar.call",
                actor=Actor.system(),
                correlation_id=cid,
                subject_user_id=req.user_id,
                request_id=req.id if str(call.endpoint) != "login" else None,
                http_status=call.http_status,
                metadata={
                    "endpoint": str(call.endpoint),
                    "outcome_class": str(call.outcome_class),
                    "call_category": str(call.category),
                    "transport_phase": str(call.transport_phase),
                    "http_status": call.http_status,
                    "latency_ms": min(call.latency_ms, 600000),
                },
            )

    async def _enter_review(self, conn, req: store.Request, status: Status, hold: str, cid) -> None:
        await store.open_review_case(conn, req.id, str(status), hold)
        await write_event(
            conn,
            "review.case_opened",
            actor=Actor.system(),
            severity="warning",
            correlation_id=cid,
            subject_user_id=req.user_id,
            request_id=req.id,
            metadata={"to_status": str(status), "hold_reason": hold},
        )

    def _keyno_hmac(self, keyno: str) -> tuple[bytes, int]:
        return crypto.keyno_hmac(self._keys.privacy_hmac, keyno)

    def _decrypt_keyno(self, req: store.Request) -> str:
        return crypto.decode_keyno(
            crypto.open_envelope(self._keys.keyno_enc, crypto.REQUEST_KEYNO, req.public_id, req.keyno_enc)
        )

    # ------------------------------------------------------------ user entry

    async def touch_user(self, tg_user) -> tuple[int, bool]:
        """Create/refresh the user row. Returns (user_id, created_now)."""
        async with self._engine.begin() as conn:
            return await store.upsert_user(
                conn,
                tg_user.id,
                first_name=(tg_user.first_name or None) and tg_user.first_name[:256],
                last_name=(tg_user.last_name or None) and tg_user.last_name[:256],
                username=tg_user.username,
                language_code=(tg_user.language_code or None) and tg_user.language_code[:16],
                count_start=False,
            )

    async def record_start(self, user_id: int, *, first_time: bool, cid: uuid.UUID) -> None:
        async with self._engine.begin() as conn:
            await store.increment_start_count(conn, user_id)
            await write_event(
                conn,
                "user.first_start" if first_time else "user.restart",
                actor=Actor.user(user_id),
                correlation_id=cid,
                subject_user_id=user_id,
            )

    async def current(self, user_id: int) -> tuple[store.Session, store.Request | None, list[store.Request]]:
        async with self._engine.begin() as conn:
            session = await store.lock_session(conn, user_id)
            active = await store.interactive_request_for_user(conn, user_id)
            held = await store.held_requests_for_user(conn, user_id)
        return session, active, held

    # ------------------------------------------------------------ consent

    async def begin_registration(self, user_id: int) -> Outcome:
        async with self._engine.begin() as conn:
            await store.lock_session(conn, user_id)
            active = await store.interactive_request_for_user(conn, user_id)
            if active is not None:
                return Outcome(
                    Result.ALREADY_IN_PROGRESS, status=Status(active.status), request_public_id=active.public_id
                )
            consent = await store.active_consent_text(conn, self._consent_version)
            if consent is None:
                return Outcome(Result.CONSENT_UNAVAILABLE)
            await store.set_session(conn, user_id, "awaiting_consent")
            return Outcome(Result.CONSENT_REQUIRED, consent_text=consent[1])

    async def consent_decision(self, user_id: int, accepted: bool, cid: uuid.UUID) -> Outcome:
        async with self._engine.begin() as conn:
            session = await store.lock_session(conn, user_id)
            if session.state != "awaiting_consent":
                return Outcome(Result.WRONG_STATE)
            consent = await store.active_consent_text(conn, self._consent_version)
            if consent is None:
                await store.set_session(conn, user_id, "idle")
                return Outcome(Result.CONSENT_UNAVAILABLE)
            if not accepted:
                await store.insert_consent(
                    conn, user_id=user_id, consent_text_id=consent[0], request_id=None,
                    decision="declined", decided_at=_now(),
                )
                await write_event(
                    conn, "consent.recorded", actor=Actor.user(user_id), correlation_id=cid,
                    subject_user_id=user_id,
                    metadata={"decision": "declined", "consent_version": self._consent_version},
                )
                await store.set_session(conn, user_id, "idle")
                return Outcome(Result.OK)
            # Accepted: bound to the request created when the subscription number arrives.
            await store.set_session(
                conn, user_id, "awaiting_keyno", consent_text_id=consent[0], consent_accepted_at=_now()
            )
            return Outcome(Result.OK)

    # ------------------------------------------------------------ submit-key

    async def submit_keyno(self, user_id: int, raw_keyno: str, cid: uuid.UUID) -> Outcome:
        try:
            keyno = normalize_keyno(raw_keyno)
        except InvalidInput as exc:
            return Outcome(Result.INVALID_INPUT, detail=exc.code)
        if not self._karvar.is_enabled(Endpoint.SUBMIT_KEY):
            # Nothing written, nothing sent; the session stays in awaiting_keyno.
            return Outcome(Result.STAGE_DISABLED)
        digest, hmac_version = self._keyno_hmac(keyno)
        public_id = uuid.uuid4()
        keyno_enc = crypto.seal(self._keys.keyno_enc, crypto.REQUEST_KEYNO, public_id, crypto.encode_keyno(keyno))

        # --- tx1: create request, bind consent, mark in-flight (committed before the call)
        try:
            async with self._engine.begin() as conn:
                session = await store.lock_session(conn, user_id)
                if session.state != "awaiting_keyno" or session.consent_text_id is None:
                    return Outcome(Result.CONSENT_REQUIRED)
                owner = await store.subscription_owner(conn, digest)
                if owner is not None:
                    return Outcome(Result.ALREADY_OWNED if owner == user_id else Result.OWNED_BY_OTHER)
                if await store.open_request_for_keyno(conn, digest) is not None:
                    return Outcome(Result.KEYNO_LOCKED)
                if await store.interactive_request_for_user(conn, user_id) is not None:
                    return Outcome(Result.ALREADY_IN_PROGRESS)
                req = await store.insert_request(
                    conn, public_id=public_id, user_id=user_id, keyno_hmac=digest,
                    keyno_hmac_key_version=hmac_version, keyno_enc=keyno_enc,
                )
                await write_event(
                    conn, "registration.created", actor=Actor.user(user_id), correlation_id=cid,
                    subject_user_id=user_id, request_id=req.id, metadata={"to_status": "awaiting_consent"},
                )
                await store.insert_consent(
                    conn, user_id=user_id, consent_text_id=session.consent_text_id, request_id=req.id,
                    decision="accepted", decided_at=session.consent_accepted_at,
                )
                await write_event(
                    conn, "consent.recorded", actor=Actor.user(user_id), correlation_id=cid,
                    subject_user_id=user_id, request_id=req.id,
                    metadata={"decision": "accepted", "consent_version": self._consent_version},
                )
                now = _now()
                margin = timedelta(seconds=self._ks.pending_margin_s)
                await store.update_request(
                    conn, req.id,
                    status=str(Status.SUBMITTING),
                    submitted_at=now,
                    pending_margin_applied=margin,
                    server_expires_at=now + timedelta(days=PENDING_WINDOW_DAYS) + margin,
                    submit_http_timeout_applied=timedelta(seconds=self._ks.total_timeout_s),
                    inflight_started_at=now,
                    last_activity_at=now,
                )
                await self._audit_status(conn, req, Status.AWAITING_CONSENT, Status.SUBMITTING, cid)
                await store.set_session(conn, user_id, "idle")
        except IntegrityError:
            # U1/U2/C16 lost a race with a concurrent request: nothing was sent.
            log.info("submit_keyno rejected by a uniqueness constraint")
            return Outcome(Result.KEYNO_LOCKED)

        # --- the call (no DB transaction open, no retry)
        result = await self._karvar.submit_key(keyno)
        decision = decisions.decide_submit(result)

        # --- tx2: record the outcome
        async with self._engine.begin() as conn:
            current = await store.lock_request(conn, req.id)
            await self._audit_calls(conn, [result.login_call, result.call], current, cid)
            if current.status != Status.SUBMITTING:
                # recovery already moved it (stale); keep that state, just log the call
                return Outcome(Result.OK, status=Status(current.status), hold_reason=current.hold_reason,
                               request_public_id=current.public_id)
            cols: dict = {
                "status": str(decision.to_status),
                "inflight_started_at": None,
                "last_http_status": result.call.http_status,
                "last_activity_at": _now(),
                "city_name": result.city_name,
                "usage_type": result.usage_type,
            }
            if decision.hold_reason:
                cols["hold_reason"] = str(decision.hold_reason)
            if decision.close_reason:
                cols["close_reason"] = str(decision.close_reason)
                cols["closed_at"] = _now()
            if decision.to_status is Status.AWAITING_ACCESS_CONFIRMATION:
                cols["mobile_enc"] = crypto.seal(
                    self._keys.mobile_enc, crypto.REQUEST_MOBILE, current.public_id,
                    crypto.encode_mobile(result.mobile),
                )
            await store.update_request(conn, current.id, **cols)
            await self._audit_status(
                conn, current, Status.SUBMITTING, decision.to_status, cid,
                hold=decision.hold_reason and str(decision.hold_reason),
                close=decision.close_reason and str(decision.close_reason),
                actor=Actor.system(),
            )
            if decision.to_status in REVIEW:
                await self._enter_review(conn, current, decision.to_status, str(decision.hold_reason), cid)
            if decision.to_status is Status.AWAITING_ACCESS_CONFIRMATION:
                await store.set_session(conn, user_id, "awaiting_access_confirmation", active_request_id=current.id)
        return Outcome(Result.OK, status=decision.to_status,
                       hold_reason=decision.hold_reason and str(decision.hold_reason),
                       request_public_id=current.public_id)

    # ------------------------------------------------------------ access / withdraw

    async def confirm_access(self, user_id: int, request_public_id: uuid.UUID, cid: uuid.UUID) -> Outcome:
        async with self._engine.begin() as conn:
            req = await store.lock_request_by_public_id(conn, request_public_id)
            if req is None or req.user_id != user_id or req.status != Status.AWAITING_ACCESS_CONFIRMATION:
                return Outcome(Result.WRONG_STATE)
            now = _now()
            await store.update_request(conn, req.id, status=str(Status.AWAITING_OTP),
                                       access_confirmed_at=now, last_activity_at=now)
            await self._audit_status(conn, req, Status.AWAITING_ACCESS_CONFIRMATION, Status.AWAITING_OTP, cid)
            await store.set_session(conn, user_id, "awaiting_otp", active_request_id=req.id)
        return Outcome(Result.OK, status=Status.AWAITING_OTP, request_public_id=request_public_id)

    async def withdraw(self, user_id: int, cid: uuid.UUID) -> Outcome:
        """Local cancel. Never cancels anything in Karvar."""
        async with self._engine.begin() as conn:
            session = await store.lock_session(conn, user_id)
            active = await store.interactive_request_for_user(conn, user_id)
            if active is None:
                if session.state in ("awaiting_consent", "awaiting_keyno"):
                    await store.set_session(conn, user_id, "idle")
                    return Outcome(Result.OK)
                return Outcome(Result.WRONG_STATE)
            req = await store.lock_request(conn, active.id)
            status = Status(req.status)
            if status in (Status.SUBMITTING, Status.VERIFYING):
                return Outcome(Result.BUSY, status=status)
            decision = decisions.decide_withdraw(status, req.bot_unclassified_verify_rejections)
            if decision is None:
                return Outcome(Result.WRONG_STATE, status=status)
            now = _now()
            cols: dict = {"status": str(decision.to_status), "last_activity_at": now}
            if status in MOBILE_PRESENT:
                cols["mobile_enc"] = None
            if decision.to_status in (Status.WITHDRAWN, Status.NEEDS_REVIEW):
                cols["user_withdrew_at"] = now
            if decision.hold_reason:
                cols["hold_reason"] = str(decision.hold_reason)
            if decision.close_reason:
                cols["close_reason"] = str(decision.close_reason)
                cols["closed_at"] = now
            await store.update_request(conn, req.id, **cols)
            await self._audit_status(conn, req, status, decision.to_status, cid,
                                     hold=decision.hold_reason and str(decision.hold_reason),
                                     close=decision.close_reason and str(decision.close_reason))
            if decision.to_status in REVIEW:
                await self._enter_review(conn, req, decision.to_status, str(decision.hold_reason), cid)
            await store.set_session(conn, user_id, "idle")
        return Outcome(Result.OK, status=decision.to_status,
                       hold_reason=decision.hold_reason and str(decision.hold_reason))

    async def record_withdrawal_intent(self, user_id: int, request_public_id: uuid.UUID, cid: uuid.UUID) -> Outcome:
        """Review states: record the wish only; status and keyno lock stay."""
        async with self._engine.begin() as conn:
            req = await store.lock_request_by_public_id(conn, request_public_id)
            if req is None or req.user_id != user_id or Status(req.status) not in REVIEW:
                return Outcome(Result.WRONG_STATE)
            if req.user_withdrew_at is None:
                await store.update_request(conn, req.id, user_withdrew_at=_now())
                await write_event(conn, "registration.withdrawal_intent", actor=Actor.user(user_id),
                                  correlation_id=cid, subject_user_id=user_id, request_id=req.id,
                                  metadata={"from_status": req.status})
        return Outcome(Result.OK, status=Status(req.status))

    # ------------------------------------------------------------ verify-otp

    async def submit_otp(self, user_id: int, raw_otp: str, cid: uuid.UUID) -> Outcome:
        try:
            otp = normalize_otp(raw_otp)
        except InvalidInput as exc:
            return Outcome(Result.INVALID_INPUT, detail=exc.code)
        if not self._karvar.is_enabled(Endpoint.VERIFY_OTP):
            # The OTP is discarded (never stored); the session stays in awaiting_otp.
            return Outcome(Result.STAGE_DISABLED)

        # --- tx1: awaiting_otp -> verifying (committed before the call)
        async with self._engine.begin() as conn:
            session = await store.lock_session(conn, user_id)
            if session.state != "awaiting_otp" or session.active_request_id is None:
                return Outcome(Result.WRONG_STATE)
            req = await store.lock_request(conn, session.active_request_id)
            if req is None or req.status != Status.AWAITING_OTP:
                return Outcome(Result.BUSY if req and req.status == Status.VERIFYING else Result.WRONG_STATE)
            try:
                keyno = self._decrypt_keyno(req)
                mobile = crypto.decode_mobile(
                    crypto.open_envelope(self._keys.mobile_enc, crypto.REQUEST_MOBILE, req.public_id, req.mobile_enc)
                )
            except crypto.EnvelopeError:
                await write_event(conn, "security.crypto_failure", actor=Actor.system(), severity="critical",
                                  correlation_id=cid, subject_user_id=user_id, request_id=req.id,
                                  metadata={"reason": "envelope_invalid"})
                log.critical("envelope_invalid for request %s", req.id)
                return Outcome(Result.WRONG_STATE, detail="envelope_invalid")
            now = _now()
            await store.update_request(conn, req.id, status=str(Status.VERIFYING),
                                       verify_call_count=req.verify_call_count + 1,
                                       inflight_started_at=now, last_activity_at=now)
            await self._audit_status(conn, req, Status.AWAITING_OTP, Status.VERIFYING, cid)

        # --- the call (never retried)
        result = await self._karvar.verify_otp(keyno, mobile, otp)
        del otp, mobile

        # --- tx2: record the outcome
        async with self._engine.begin() as conn:
            current = await store.lock_request(conn, req.id)
            await self._audit_calls(conn, [result.login_call, result.call], current, cid)
            if current.status != Status.VERIFYING:
                return Outcome(Result.OK, status=Status(current.status), hold_reason=current.hold_reason)
            decision = decisions.decide_verify(result, current.bot_unclassified_verify_rejections)
            now = _now()
            cols: dict = {
                "status": str(decision.to_status),
                "inflight_started_at": None,
                "last_http_status": result.call.http_status,
                "last_activity_at": now,
            }
            new_k = current.bot_unclassified_verify_rejections + decision.unclassified_increment
            if decision.unclassified_increment:
                cols["bot_unclassified_verify_rejections"] = new_k
            if decision.not_sent_increment:
                cols["verify_not_sent_count"] = current.verify_not_sent_count + 1
            if decision.to_status not in MOBILE_PRESENT:
                cols["mobile_enc"] = None
            if decision.hold_reason:
                cols["hold_reason"] = str(decision.hold_reason)
            if decision.close_reason:
                cols["close_reason"] = str(decision.close_reason)
                cols["closed_at"] = now
            if decision.to_status is Status.VERIFIED:
                cols["verified_at"] = now
            await store.update_request(conn, current.id, **cols)
            await self._audit_status(
                conn, current, Status.VERIFYING, decision.to_status, cid,
                hold=decision.hold_reason and str(decision.hold_reason),
                close=decision.close_reason and str(decision.close_reason),
                k=new_k if decision.unclassified_increment else None,
                actor=Actor.system(),
            )
            if decision.to_status is Status.VERIFIED:
                sub_public_id = uuid.uuid4()
                await store.insert_subscription(
                    conn,
                    public_id=sub_public_id,
                    keyno_hmac=current.keyno_hmac,
                    keyno_hmac_key_version=current.keyno_hmac_key_version,
                    keyno_enc=crypto.seal(self._keys.keyno_enc, crypto.SUBSCRIPTION_KEYNO, sub_public_id,
                                          crypto.encode_keyno(keyno)),
                    owner_user_id=current.user_id,
                    origin_request_id=current.id,
                    karvar_state_at=now,
                    city_name=current.city_name,
                    usage_type=current.usage_type,
                )
            if decision.to_status in REVIEW:
                await self._enter_review(conn, current, decision.to_status, str(decision.hold_reason), cid)
            if decision.to_status is not Status.AWAITING_OTP:
                await store.set_session(conn, user_id, "idle")
        remaining = None
        if decision.to_status is Status.AWAITING_OTP and decision.unclassified_increment:
            remaining = UNCLASSIFIED_VERIFY_LIMIT - new_k
        return Outcome(Result.OK, status=decision.to_status,
                       hold_reason=decision.hold_reason and str(decision.hold_reason),
                       detail="not_sent" if decision.not_sent_increment else None,
                       remaining_attempts=remaining)

    # ------------------------------------------------------------ subscriptions

    async def my_subscriptions(self, user_id: int) -> list[tuple[str, str | None, datetime]]:
        async with self._engine.begin() as conn:
            rows = await store.list_subscriptions(conn, user_id)
        out = []
        for row in rows:
            keyno = crypto.decode_keyno(
                crypto.open_envelope(self._keys.keyno_enc, crypto.SUBSCRIPTION_KEYNO, row.public_id, row.keyno_enc)
            )
            out.append((keyno, row.city_name, row.created_at))
        return out


__all__ = ["RegistrationService", "Outcome", "Result"]
