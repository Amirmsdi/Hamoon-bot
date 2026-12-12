import { KARVAR_ENABLED, normalizeKeyno, normalizeOtp, STATUS, decideWithdraw, decideExpiry, decideStale, canTransition } from './logic.js';

export const RESULT = Object.freeze({
  OK: 'ok', INVALID_INPUT: 'invalid_input', ALREADY_IN_PROGRESS: 'already_in_progress',
  ALREADY_OWNED: 'already_owned', OWNED_BY_OTHER: 'owned_by_other', KEYNO_LOCKED: 'keyno_locked',
  WRONG_STATE: 'wrong_state', BUSY: 'busy', CONSENT_REQUIRED: 'consent_required',
  CONSENT_UNAVAILABLE: 'consent_unavailable', STAGE_DISABLED: 'stage_disabled',
});

// Adapter-driven service logic. The runtime adapter is store.js; tests inject a mock repository.
// This mirrors the Python service boundary and makes the disabled interlock testable without I/O.
export async function beginRegistration(repo, userId, consentVersion) {
  const session = await repo.getSession(userId);
  const active = await repo.getInteractiveRequest(userId);
  if (active) return { result: RESULT.ALREADY_IN_PROGRESS, status: active.status };
  const consent = await repo.getActiveConsent(consentVersion);
  if (!consent) return { result: RESULT.CONSENT_UNAVAILABLE };
  await repo.setSession(userId, 'awaiting_keyno', { consentTextId: consent.id, consentAcceptedAt: repo.now() });
  return { result: RESULT.OK, consentText: consent.body };
}

export async function submitKeyno(repo, userId, rawKeyno, correlationId) {
  const parsed = normalizeKeyno(rawKeyno);
  if (!parsed.ok) return { result: RESULT.INVALID_INPUT, detail: parsed.code };
  // Match Python exactly: return before DB reads/writes or external calls when disabled.
  if (!KARVAR_ENABLED) return { result: RESULT.STAGE_DISABLED };
  // No code after this guard may be used in this migration; no crypto/credentials are available.
  return { result: RESULT.STAGE_DISABLED };
}

export async function confirmAccess(repo, userId, publicId, correlationId) {
  const request = await repo.getRequestByPublicId(publicId);
  if (!request || request.userId !== userId || request.status !== STATUS.AWAITING_ACCESS) return { result: RESULT.WRONG_STATE };
  if (!canTransition(request.status, STATUS.AWAITING_OTP)) return { result: RESULT.WRONG_STATE };
  if (!await repo.transitionRequest(request, STATUS.AWAITING_OTP, { accessConfirmedAt: repo.now() }, correlationId)) {
    return { result: RESULT.BUSY, status: request.status };
  }
  await repo.setSession(userId, 'awaiting_otp', { activeRequestId: request.id });
  return { result: RESULT.OK, status: STATUS.AWAITING_OTP };
}

export async function submitOtp(repo, userId, rawOtp, correlationId) {
  const parsed = normalizeOtp(rawOtp);
  if (!parsed.ok) return { result: RESULT.INVALID_INPUT, detail: parsed.code };
  // OTP contents are never stored, logged or sent while the hard feature interlock is off.
  if (!KARVAR_ENABLED) return { result: RESULT.STAGE_DISABLED };
  return { result: RESULT.STAGE_DISABLED };
}

export async function withdraw(repo, userId, correlationId) {
  const session = await repo.getSession(userId);
  const request = await repo.getInteractiveRequest(userId);
  if (!request) {
    if (['awaiting_consent','awaiting_keyno'].includes(session.state)) {
      await repo.setSession(userId, 'idle');
      return { result: RESULT.OK };
    }
    return { result: RESULT.WRONG_STATE };
  }
  if ([STATUS.SUBMITTING, STATUS.VERIFYING].includes(request.status)) return { result: RESULT.BUSY, status: request.status };
  const decision = decideWithdraw(request.status, request.botUnclassifiedVerifyRejections);
  if (!decision) return { result: RESULT.WRONG_STATE, status: request.status };
  if (!canTransition(request.status, decision.toStatus)) return { result: RESULT.WRONG_STATE };
  if (!await repo.transitionRequest(request, decision.toStatus, {
    holdReason: decision.holdReason ?? null,
    closeReason: decision.closeReason ?? null,
    closedAt: decision.closeReason ? repo.now() : null,
    userWithdrewAt: [STATUS.WITHDRAWN, STATUS.NEEDS_REVIEW].includes(decision.toStatus) ? repo.now() : null,
    mobileEnc: null,
  }, correlationId)) return { result: RESULT.BUSY, status: request.status };
  await repo.setSession(userId, 'idle');
  if (decision.toStatus === STATUS.NEEDS_REVIEW) await repo.openReviewCase({ ...request, status: decision.toStatus }, decision.holdReason, correlationId);
  return { result: RESULT.OK, status: decision.toStatus, holdReason: decision.holdReason ?? null };
}

export async function recoverStale(repo, request, correlationId) {
  const decision = decideStale(request.status);
  if (!decision) return { changed: false };
  if (!canTransition(request.status, decision.toStatus)) return { changed: false };
  if (!await repo.transitionRequest(request, decision.toStatus, {
    holdReason: decision.holdReason, inflightStartedAt: null,
    ...(request.status === STATUS.VERIFYING ? { mobileEnc: null } : {}),
  }, correlationId)) return { changed: false };
  await repo.openReviewCase({ ...request, status: decision.toStatus }, decision.holdReason, correlationId);
  return { changed: true, status: decision.toStatus };
}

export async function expireRequest(repo, request, correlationId) {
  const decision = decideExpiry(request.status, request.botUnclassifiedVerifyRejections);
  if (!decision || !canTransition(request.status, decision.toStatus)) return { changed: false };
  if (!await repo.transitionRequest(request, decision.toStatus, {
    holdReason: decision.holdReason ?? null, closeReason: decision.closeReason ?? null,
    closedAt: decision.closeReason ? repo.now() : null, mobileEnc: null,
  }, correlationId)) return { changed: false };
  if (decision.toStatus === STATUS.NEEDS_REVIEW) await repo.openReviewCase({ ...request, status: decision.toStatus }, decision.holdReason, correlationId);
  return { changed: true, status: decision.toStatus };
}

export async function expireConsentRequest(repo, request, correlationId) {
  if (request.status !== STATUS.AWAITING_CONSENT || !canTransition(request.status, STATUS.CANCELLED)) {
    return { changed: false };
  }
  const changed = await repo.transitionRequest(request, STATUS.CANCELLED, {
    closeReason: 'consent_inactivity_timeout', closedAt: repo.now(),
  }, correlationId);
  return { changed: Boolean(changed), status: changed ? STATUS.CANCELLED : request.status };
}
