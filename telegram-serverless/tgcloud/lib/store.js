import { db } from 'sdk';
import { and, eq, inArray, isNull, lte, or, sql } from 'sdk/db';
import { users, sessions, admins, auditEvents, allowedUsers, consentTexts, registrationRequests, reviewCases, subscriptions } from '../schema.js';
import { INTERACTIVE, auditMetadataForEvent } from './logic.js';

const INTERACTIVE_VALUES = [...INTERACTIVE];

async function ensureSession(userId, now) {
  try {
    await db.insert(sessions).values({ userId, state: 'idle', createdAt: now, updatedAt: now }).run();
  } catch (error) {
    // Concurrent first-contact updates may both try to create the same session row.
    const existing = await db.select().from(sessions).where(eq(sessions.userId, userId)).get();
    if (!existing) throw error;
  }
}

export async function touchUser(from) {
  const prior = await db.select().from(users).where(eq(users.telegramId, from.id)).get();
  const now = new Date();
  if (prior) {
    await db.update(users).set({
      username: from.username ?? null,
      firstName: from.first_name ? from.first_name.slice(0, 256) : null,
      lastName: from.last_name ? from.last_name.slice(0, 256) : null,
      languageCode: from.language_code ? from.language_code.slice(0, 16) : null,
      lastSeenAt: now,
      updatedAt: now,
    }).where(eq(users.id, prior.id)).run();
    await ensureSession(prior.id, now);
    return { ...prior, firstContact: false };
  }
  let created;
  try {
    [created] = await db.insert(users).values({
      telegramId: from.id,
      username: from.username ?? null,
      firstName: from.first_name ? from.first_name.slice(0, 256) : null,
      lastName: from.last_name ? from.last_name.slice(0, 256) : null,
      languageCode: from.language_code ? from.language_code.slice(0, 16) : null,
      status: 'active', startCount: 0, firstSeenAt: now, lastSeenAt: now, createdAt: now, updatedAt: now,
    }).returning().run();
  } catch {
    // Concurrent first contact: re-read the row protected by telegram_id UNIQUE.
    created = await db.select().from(users).where(eq(users.telegramId, from.id)).get();
    if (!created) throw new Error('user_upsert_failed');
    return { ...created, firstContact: false };
  }
  await ensureSession(created.id, now);
  return { ...created, firstContact: true };
}

export async function recordStart(userId, firstContact, correlationId) {
  await db.update(users).set({ startCount: sql`${users.startCount} + 1`, updatedAt: new Date() }).where(eq(users.id, userId)).run();
  await audit(firstContact ? 'user.first_start' : 'user.restart', { actorUserId: userId, subjectUserId: userId, correlationId });
}

export async function isActiveAdmin(telegramId) {
  const row = await db.select().from(admins).where(eq(admins.telegramId, telegramId)).get();
  return row?.status === 'active' ? row : null;
}

export async function isAllowed(telegramId) {
  const row = await db.select().from(allowedUsers).where(eq(allowedUsers.telegramId, telegramId)).get();
  return row?.status === 'active';
}

export async function isBlocked(userId) {
  const row = await db.select().from(users).where(eq(users.id, userId)).get();
  return row?.status === 'blocked';
}

export async function getSession(userId) {
  const row = await db.select().from(sessions).where(eq(sessions.userId, userId)).get();
  return row ?? { userId, state: 'idle', activeRequestId: null, consentTextId: null };
}
export async function stateFor(userId) { return (await getSession(userId)).state; }

export async function setSession(userId, state, extra = {}) {
  const now = new Date();
  const values = {
    userId, state,
    activeRequestId: extra.activeRequestId ?? null,
    consentTextId: extra.consentTextId ?? null,
    consentAcceptedAt: extra.consentAcceptedAt ?? null,
    updatedAt: now,
  };
  await db.insert(sessions).values({ ...values, createdAt: now }).onConflictDoUpdate({
    target: sessions.userId,
    set: { state, activeRequestId: values.activeRequestId, consentTextId: values.consentTextId,
      consentAcceptedAt: values.consentAcceptedAt, updatedAt: now },
  }).run();
}

export async function getActiveConsent(version) {
  return db.select().from(consentTexts).where(and(
    eq(consentTexts.kind, 'registration'), eq(consentTexts.version, version), isNull(consentTexts.retiredAt),
  )).get();
}

export async function getInteractiveRequest(userId) {
  return db.select().from(registrationRequests).where(and(
    eq(registrationRequests.userId, userId), inArray(registrationRequests.status, INTERACTIVE_VALUES),
  )).get();
}

export async function getRequestByPublicId(publicId) {
  return db.select().from(registrationRequests).where(eq(registrationRequests.publicId, publicId)).get();
}

export async function transitionRequest(request, nextStatus, fields = {}, correlationId) {
  if (!request || request.status === nextStatus) return false;
  const now = new Date();
  const set = { ...fields, status: nextStatus, statusChangedAt: now, updatedAt: now, lastActivityAt: now };
  const result = await db.update(registrationRequests).set(set).where(and(
    eq(registrationRequests.id, request.id), eq(registrationRequests.status, request.status),
  )).run();
  if (result.rowsAffected !== 1) return false;
  await audit('registration.status_changed', {
    actorUserId: request.userId, subjectUserId: request.userId, requestId: request.id, correlationId,
    metadata: { from_status: request.status, to_status: nextStatus,
      ...(fields.holdReason ? { hold_reason: fields.holdReason } : {}),
      ...(fields.closeReason ? { close_reason: fields.closeReason } : {}) },
  });
  return true;
}

export async function openReviewCase(request, holdReason, correlationId) {
  const now = new Date();
  await db.insert(reviewCases).values({
    requestId: request.id, openedAt: now, openedStatus: request.status, openedHoldReason: holdReason,
  }).onConflictDoUpdate({ target: reviewCases.requestId, set: { openedAt: now, openedStatus: request.status, openedHoldReason: holdReason } }).run();
  await audit('review.case_opened', { actorUserId: request.userId, subjectUserId: request.userId,
    requestId: request.id, correlationId, source: 'bot', severity: 'warning',
    metadata: { to_status: request.status, hold_reason: holdReason } });
}

const AUDIT_EVENTS = new Set([
  'user.first_start','user.restart','security.access_denied','security.crypto_failure','consent.recorded',
  'registration.created','registration.status_changed','registration.withdrawal_intent','karvar.call',
  'review.case_opened','system.worker_run','admin.created','admin.role_changed','admin.status_changed',
  'admin.telegram_linked','auth.login_succeeded','auth.login_failed','auth.logout','auth.mfa_enrolled',
  'auth.password_changed','review.resolution_proposed','review.evidence_added','review.resolution_approved',
  'review.resolution_rejected','review.resolution_withdrawn','review.resolution_expired','review.sensitive_viewed',
  'security.rbac_denied','admin.user_status_changed',
]);
export async function audit(eventType, options = {}) {
  if (!AUDIT_EVENTS.has(eventType)) throw new Error('audit_event_type_invalid');
  const {
    actorUserId = null, actorAdminId = null, subjectUserId = null, subjectAdminId = null,
    requestId = null, subscriptionId = null, correlationId = null, source = 'bot',
    severity = 'info', outcome = null, httpStatus = null, metadata = {},
  } = options;
  await db.insert(auditEvents).values({
    eventType, severity, actorType: actorAdminId ? 'admin' : actorUserId ? 'user' : 'system',
    actorUserId, actorAdminId, subjectUserId, subjectAdminId, requestId, subscriptionId,
    occurredAt: new Date(), correlationId, source, outcome, httpStatus,
    codeExtraction: 'not_attempted', metadata: auditMetadataForEvent(eventType, metadata),
  }).run();
}

export async function listSubscriptions(userId) {
  return db.select().from(subscriptions).where(and(
    eq(subscriptions.ownerUserId, userId), eq(subscriptions.listingState, 'listed'),
  )).orderBy(subscriptions.createdAt).all();
}

export async function listHeldRequests(userId) {
  return db.select().from(registrationRequests).where(and(
    eq(registrationRequests.userId, userId), inArray(registrationRequests.status,
      ['submission_unknown','verification_unknown','needs_review','withdrawn']),
  )).orderBy(registrationRequests.createdAt).all();
}

export async function listDueMaintenanceRequests(now) {
  const staleBefore = new Date(now.getTime() - 150 * 1000); // Python's 30s default timeout + 2m grace
  const consentBefore = new Date(now.getTime() - 30 * 60 * 1000);
  return db.select().from(registrationRequests).where(or(
    and(inArray(registrationRequests.status, ['submitting','verifying']), lte(registrationRequests.inflightStartedAt, staleBefore)),
    and(inArray(registrationRequests.status, ['awaiting_access_confirmation','awaiting_otp','withdrawn']), lte(registrationRequests.serverExpiresAt, now)),
    and(eq(registrationRequests.status, 'awaiting_consent'), lte(registrationRequests.lastActivityAt, consentBefore)),
  )).orderBy(registrationRequests.id).limit(100).all();
}

export async function resetSessionForRequest(request) {
  await db.update(sessions).set({ state: 'idle', activeRequestId: null, consentTextId: null,
    consentAcceptedAt: null, updatedAt: new Date() }).where(and(
    eq(sessions.userId, request.userId), eq(sessions.activeRequestId, request.id),
  )).run();
}

export const registrationRepository = Object.freeze({
  getSession, getInteractiveRequest, getActiveConsent, getRequestByPublicId,
  setSession, transitionRequest, openReviewCase, now: () => new Date(),
});
