import { canCreateAdmin, canManageAdmin, hasPermission, REVIEW_OUTCOMES, EVIDENCE_TYPES } from './logic.js';

export class AdminPolicyError extends Error {
  constructor(code) { super(code); this.code = code; }
}

function utf8Length(value) {
  let bytes = 0;
  for (const char of value) {
    const point = char.codePointAt(0);
    bytes += point <= 0x7f ? 1 : point <= 0x7ff ? 2 : point <= 0xffff ? 3 : 4;
  }
  return bytes;
}

export function requirePermission(admin, permission) {
  if (!admin || admin.status !== 'active' || !hasPermission(admin.role, permission)) throw new AdminPolicyError('forbidden');
  return true;
}
export function requireAdminCreate(actorRole, newRole) {
  if (!['owner','admin','support','viewer'].includes(newRole) || !canCreateAdmin(actorRole)) throw new AdminPolicyError('forbidden');
  return true;
}
export function requireAdminChange(actor, target, change) {
  if (!actor || !target || !canManageAdmin(actor.role, target.telegramId, actor.telegramId)) throw new AdminPolicyError('forbidden');
  if (change?.status === 'active' && actor.role !== 'owner') throw new AdminPolicyError('forbidden');
  return true;
}
export function canProposeResolution(admin, request) {
  if (!admin || !hasPermission(admin.role, 'review.propose')) return false;
  return Boolean(REVIEW_OUTCOMES[request.status]?.length);
}
export function validateResolutionProposal(admin, request, proposal) {
  if (!canProposeResolution(admin, request)) throw new AdminPolicyError('forbidden');
  if (!REVIEW_OUTCOMES[request.status].includes(proposal.outcome)) throw new AdminPolicyError('invalid_outcome');
  if (proposal.outcome === 'activation_confirmed' && request.verifyCallCount < 1) throw new AdminPolicyError('activation_requires_otp_attempt');
  if (!EVIDENCE_TYPES.includes(proposal.evidenceType)) throw new AdminPolicyError('invalid_evidence_type');
  const reference = String(proposal.reference ?? '').trim();
  const note = String(proposal.note ?? '').trim();
  if (!reference || /[\r\n]/u.test(reference) || utf8Length(reference) > 64) throw new AdminPolicyError('invalid_reference');
  if (!note || utf8Length(note) > 400) throw new AdminPolicyError('invalid_note');
  return { outcome: proposal.outcome, evidenceType: proposal.evidenceType, reference, note };
}
export function canDecideResolution(decider, proposal, request, now = Date.now()) {
  if (!decider || !['owner','admin'].includes(decider.role)) return { allowed: false, blocker: 'role' };
  if (proposal.state !== 'pending' || request.closedAt) return { allowed: false, blocker: 'closed' };
  if (proposal.proposedByAdminId === decider.id) return { allowed: false, blocker: 'own_proposal' };
  if (proposal.expiresAt <= now) return { allowed: false, blocker: 'expired' };
  if (proposal.requestId !== request.id) return { allowed: false, blocker: 'request_mismatch' };
  if (!decider.telegramId) return { allowed: false, blocker: 'no_telegram' };
  return { allowed: true, blocker: null };
}
