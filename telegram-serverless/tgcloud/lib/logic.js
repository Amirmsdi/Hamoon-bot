export const KARVAR_ENABLED = false; // hard interlock: no environment/config override in this migration
export const ADMIN_CONSOLE_ENABLED = false; // fail closed until password/TOTP-backed sessions exist
export const SESSION_IDLE = 'idle';
export const SESSION_AWAITING_KEYNO = 'awaiting_keyno';
export const SESSION_AWAITING_ACCESS = 'awaiting_access_confirmation';
export const SESSION_AWAITING_OTP = 'awaiting_otp';

export const STATUS = Object.freeze({
  AWAITING_CONSENT: 'awaiting_consent', SUBMITTING: 'submitting',
  AWAITING_ACCESS: 'awaiting_access_confirmation', AWAITING_OTP: 'awaiting_otp', VERIFYING: 'verifying',
  SUBMISSION_UNKNOWN: 'submission_unknown', WITHDRAWN: 'withdrawn',
  VERIFICATION_UNKNOWN: 'verification_unknown', NEEDS_REVIEW: 'needs_review',
  VERIFIED: 'verified', FAILED: 'failed', EXPIRED: 'expired', CANCELLED: 'cancelled',
});
export const INTERACTIVE = new Set([STATUS.AWAITING_CONSENT, STATUS.SUBMITTING, STATUS.AWAITING_ACCESS, STATUS.AWAITING_OTP, STATUS.VERIFYING]);
export const REVIEW = new Set([STATUS.SUBMISSION_UNKNOWN, STATUS.VERIFICATION_UNKNOWN, STATUS.NEEDS_REVIEW]);
export const HOLD = new Set([...REVIEW, STATUS.WITHDRAWN]);
export const TERMINAL = new Set([STATUS.VERIFIED, STATUS.FAILED, STATUS.EXPIRED, STATUS.CANCELLED]);
export const OPEN = new Set([...INTERACTIVE, ...HOLD]);
export const MOBILE_PRESENT = new Set([STATUS.AWAITING_ACCESS, STATUS.AWAITING_OTP, STATUS.VERIFYING]);
export const INFLIGHT = new Set([STATUS.SUBMITTING, STATUS.VERIFYING]);

export const HOLD_REASON = Object.freeze({
  SUBMIT_4XX: 'submit_4xx_unclassified', SUBMIT_401: 'submit_401', SUBMIT_5XX: 'submit_5xx',
  SUBMIT_TIMEOUT: 'submit_timeout', SUBMIT_CONNECTION: 'submit_connection_lost', SUBMIT_STALE: 'submit_stale_inflight',
  SUBMIT_NO_MOBILE: 'submit_success_without_valid_mobile', SUBMIT_BAD_BODY: 'submit_success_invalid_body',
  SUBMIT_STATUS: 'submit_success_status_not_true', VERIFY_LIMIT: 'verify_unclassified_limit_reached',
  ABANDONED: 'abandoned_after_unclassified_rejection', EXPIRED_UNCLASSIFIED: 'expired_after_unclassified_rejection',
  VERIFY_4XX: 'verify_4xx_unclassified', VERIFY_401: 'verify_401', VERIFY_5XX: 'verify_5xx',
  VERIFY_TIMEOUT: 'verify_timeout', VERIFY_CONNECTION: 'verify_connection_lost',
  VERIFY_BAD_BODY: 'verify_success_invalid_body', VERIFY_STATUS: 'verify_status_not_true', VERIFY_STALE: 'verify_stale_inflight',
});

export const TRANSITIONS = new Set([
  ['awaiting_consent','submitting'], ['awaiting_consent','cancelled'],
  ['submitting','awaiting_access_confirmation'], ['submitting','needs_review'], ['submitting','failed'], ['submitting','submission_unknown'],
  ['awaiting_access_confirmation','awaiting_otp'], ['awaiting_access_confirmation','withdrawn'], ['awaiting_access_confirmation','expired'],
  ['awaiting_otp','verifying'], ['awaiting_otp','withdrawn'], ['awaiting_otp','expired'], ['awaiting_otp','needs_review'],
  ['verifying','verified'], ['verifying','awaiting_otp'], ['verifying','needs_review'], ['verifying','verification_unknown'],
  ['withdrawn','cancelled'],
  ...[
    ['submission_unknown','failed'], ['submission_unknown','expired'],
    ['verification_unknown','verified'], ['verification_unknown','failed'], ['verification_unknown','expired'],
    ['needs_review','verified'], ['needs_review','failed'], ['needs_review','expired'],
  ],
].map(([a,b]) => `${a}>${b}`));

export const REVIEW_OUTCOMES = Object.freeze({
  submission_unknown: ['not_registered_confirmed','not_activated_confirmed'],
  verification_unknown: ['activation_confirmed','not_registered_confirmed','not_activated_confirmed'],
  needs_review: ['activation_confirmed','not_registered_confirmed','not_activated_confirmed'],
});
export const RESOLUTION_TARGET = Object.freeze({
  activation_confirmed: { status: STATUS.VERIFIED, close: 'review_confirmed_activation' },
  not_registered_confirmed: { status: STATUS.FAILED, close: 'review_confirmed_not_registered' },
  not_activated_confirmed: { status: STATUS.EXPIRED, close: 'review_confirmed_not_activated' },
});
export const EVIDENCE_TYPES = Object.freeze(['karvar_panel_record','karvar_official_letter','karvar_support_ticket']);

const DIGITS = new Map([...`۰۱۲۳۴۵۶۷۸۹٠١٢٣٤٥٦٧٨٩`].map((c, i) => [c, String(i % 10)]));
export function toAsciiDigits(value) { return [...String(value ?? '')].map((c) => DIGITS.get(c) ?? c).join(''); }

export function normalizeKeyno(raw) {
  const value = toAsciiDigits(raw).trim().replace(/\s/gu, '');
  if (!value) return { ok: false, code: 'keyno_empty' };
  if (!/^\d+$/u.test(value)) return { ok: false, code: 'keyno_not_digits' };
  const normalized = value.replace(/^0+/u, '');
  if (!normalized) return { ok: false, code: 'keyno_all_zero' };
  if (normalized.length > 20) return { ok: false, code: 'keyno_too_long' };
  return { ok: true, value: normalized };
}

export function normalizeMobile(raw) {
  if (typeof raw !== 'string') return null;
  let value = toAsciiDigits(raw).trim().replace(/ /gu, '');
  if (value.startsWith('+98')) value = `0${value.slice(3)}`;
  else if (value.startsWith('0098')) value = `0${value.slice(4)}`;
  else if (value.startsWith('98') && value.length === 12) value = `0${value.slice(2)}`;
  else if (value.startsWith('9') && value.length === 10) value = `0${value}`;
  return /^09\d{9}$/u.test(value) ? value : null;
}

export function normalizeOtp(raw) {
  const value = toAsciiDigits(raw).replace(/\s/gu, '');
  if (!/^\d+$/u.test(value)) return { ok: false, code: 'otp_not_digits' };
  if (value.length < 4 || value.length > 8) return { ok: false, code: 'otp_bad_length' };
  return { ok: true, value };
}

export function maskMobile(raw) {
  const value = normalizeMobile(raw);
  return value ? `${value.slice(0, 3)}****${value.slice(-2)}` : null;
}
export function maskKeyno(raw) {
  if (typeof raw !== 'string') return null;
  return `${'•'.repeat(Math.max(raw.length - 4, 0))}${raw.slice(-4)}`;
}

export function canTransition(from, to) { return TRANSITIONS.has(`${from}>${to}`); }
export function karvarCallAllowed(_operation) { return KARVAR_ENABLED; }

function unknownReason(call, prefix) {
  if (call.httpStatus === 401) return `${prefix}_401`;
  if (call.httpStatus != null && call.httpStatus >= 500) return `${prefix}_5xx`;
  if (['ReadTimeout','WriteTimeout','PoolTimeout','ConnectTimeout'].includes(call.exceptionClass)) return `${prefix}_timeout`;
  return `${prefix}_connection_lost`;
}

export function decideSubmit({ call, body }) {
  if (call.outcomeClass === 'not_sent') return { toStatus: STATUS.FAILED, closeReason: 'not_sent' };
  if (call.outcomeClass === 'success') return body === 'ok_with_mobile'
    ? { toStatus: STATUS.AWAITING_ACCESS }
    : { toStatus: STATUS.NEEDS_REVIEW, holdReason: HOLD_REASON.SUBMIT_NO_MOBILE };
  if (call.outcomeClass === 'invalid_response') return {
    toStatus: STATUS.NEEDS_REVIEW,
    holdReason: body === 'status_not_true' ? HOLD_REASON.SUBMIT_STATUS : HOLD_REASON.SUBMIT_BAD_BODY,
  };
  if (call.outcomeClass === 'rejected' && call.httpStatus !== 401 && (call.httpStatus ?? 0) < 500) {
    return { toStatus: STATUS.SUBMISSION_UNKNOWN, holdReason: HOLD_REASON.SUBMIT_4XX };
  }
  return { toStatus: STATUS.SUBMISSION_UNKNOWN, holdReason: unknownReason(call, 'submit') };
}

export function decideVerify({ call, body }) {
  if (call.outcomeClass === 'not_sent') return { toStatus: STATUS.AWAITING_OTP, notSentIncrement: 1 };
  if (call.outcomeClass === 'success' && body === 'ok') return { toStatus: STATUS.VERIFIED, closeReason: 'verify_succeeded' };
  if (call.outcomeClass === 'invalid_response') return {
    toStatus: STATUS.VERIFICATION_UNKNOWN,
    holdReason: body === 'status_not_true' ? HOLD_REASON.VERIFY_STATUS : HOLD_REASON.VERIFY_BAD_BODY,
  };
  if (call.outcomeClass === 'rejected' && call.httpStatus !== 401 && (call.httpStatus ?? 0) < 500) {
    return { toStatus: STATUS.VERIFICATION_UNKNOWN, holdReason: HOLD_REASON.VERIFY_4XX };
  }
  return { toStatus: STATUS.VERIFICATION_UNKNOWN, holdReason: unknownReason(call, 'verify') };
}

export function decideWithdraw(status, unclassified = 0) {
  if ([STATUS.AWAITING_ACCESS, STATUS.AWAITING_OTP].includes(status)) {
    if (status === STATUS.AWAITING_OTP && unclassified > 0) return { toStatus: STATUS.NEEDS_REVIEW, holdReason: HOLD_REASON.ABANDONED };
    return { toStatus: STATUS.WITHDRAWN };
  }
  if (status === STATUS.AWAITING_CONSENT) return { toStatus: STATUS.CANCELLED, closeReason: 'user_cancelled_before_submit' };
  return null;
}

export function decideExpiry(status, unclassified = 0) {
  if ([STATUS.AWAITING_ACCESS, STATUS.AWAITING_OTP].includes(status)) {
    if (status === STATUS.AWAITING_OTP && unclassified > 0) return { toStatus: STATUS.NEEDS_REVIEW, holdReason: HOLD_REASON.EXPIRED_UNCLASSIFIED };
    return { toStatus: STATUS.EXPIRED, closeReason: 'pending_window_elapsed' };
  }
  if (status === STATUS.WITHDRAWN) return { toStatus: STATUS.CANCELLED, closeReason: 'withdrawn_window_elapsed' };
  return null;
}

export function decideStale(status) {
  if (status === STATUS.SUBMITTING) return { toStatus: STATUS.SUBMISSION_UNKNOWN, holdReason: HOLD_REASON.SUBMIT_STALE };
  if (status === STATUS.VERIFYING) return { toStatus: STATUS.VERIFICATION_UNKNOWN, holdReason: HOLD_REASON.VERIFY_STALE };
  return null;
}

export const PERMISSIONS = Object.freeze([
  'dashboard.view','requests.view','requests.view_sensitive','review.view','review.propose','review.decide',
  'subscriptions.view','audit.view','admins.view','admins.manage','users.view','users.manage',
]);
const ALL = new Set(PERMISSIONS);
const ROLE_PERMISSIONS = Object.freeze({
  owner: ALL,
  admin: new Set(PERMISSIONS.filter((p) => p !== 'admins.manage')),
  support: new Set(['dashboard.view','requests.view','requests.view_sensitive','review.view','review.propose','subscriptions.view','users.view']),
  viewer: new Set(['dashboard.view','requests.view','subscriptions.view']),
});
export function hasPermission(role, permission) { return ROLE_PERMISSIONS[role]?.has(permission) ?? false; }
export function canCreateAdmin(role) { return role === 'owner'; }
export function canManageAdmin(role, targetTelegramId, actorTelegramId) { return role === 'owner' && targetTelegramId !== actorTelegramId; }

export function validCallback(data) {
  if (typeof data !== 'string' || data.length === 0 || data.length > 64) return false;
  if (/^(menu|help|register|my_subscriptions|reg|subs|keyno_help|cancel)$/u.test(data)) return true;
  if (/^(?:acc:(?:yes|no):|consent:)[0-9a-f-]{36}$/iu.test(data)) return true;
  if (data === 'adm:home' || data === 'adm:noop' || data === 'adm:no' || /^adm:ok:[0-9a-f]{8}$/iu.test(data)) return true;
  const n = String.raw`\d{1,15}`;
  const page = String.raw`\d{1,6}`;
  const id = String.raw`[0-9a-f-]{36}`;
  return new RegExp(`^adm:(?:u:(?:l:${page}|v:${n}|h:${n}:${page}|s|b:${n}|ub:${n})|s:(?:l:${page}|s|v:${id})|r:(?:f|l:[a-z_]{1,32}:${page}|v:${id}|x:${id}|p:${id})|po:(?:activation_confirmed|not_registered_confirmed|not_activated_confirmed)|pe:(?:karvar_panel_record|karvar_official_letter|karvar_support_ticket)|rv:(?:l:${page}|v:${id}|x:${id}|a:${id}|j:${id})|st:${page}|a:(?:f|l:[a-z_]{1,32}:${page}:${page}|t:${n}:${page}:${page}|u)|ad:(?:l|v:${id}|n|nr:${n}:(?:owner|admin|support|viewer)|r:${id}:(?:owner|admin|support|viewer)|d:${id}|e:${id})|sys)$`, 'u').test(data);
}

export function safeAuditMetadata(input = {}) {
  const allowed = new Set([
    'from_status','to_status','hold_reason','close_reason','endpoint','outcome_class','call_category','transport_phase',
    'http_status','latency_ms','unclassified_count','limit_value','limit_source','job','checked','succeeded','failed',
    'consent_version','decision','reason','role','from_role','to_role','admin_status','from_admin_status',
    'auth_channel','auth_failure','resolution_id','resolution_outcome','evidence_type','sensitive_field','permission',
    'from_user_status','user_status',
  ]);
  const clean = {};
  for (const [key, value] of Object.entries(input)) {
    if (!allowed.has(key) || key === 'otp' || key === 'mobile' || key === 'keyno' || key === 'password' || key === 'token') continue;
    if (typeof value === 'string' && value.length <= 64) clean[key] = value;
    else if (Number.isSafeInteger(value) && value >= 0
      && (key !== 'http_status' || (value >= 100 && value <= 599))
      && (key !== 'latency_ms' || value <= 600000)
      && (!['checked','succeeded','failed'].includes(key) || value <= 1000000)
      && (key !== 'unclassified_count' || value <= 3)) clean[key] = value;
  }
  return clean;
}

export const AUDIT_EVENT_METADATA = Object.freeze({
  'user.first_start': [], 'user.restart': [],
  'security.access_denied': ['reason'], 'security.crypto_failure': ['reason'],
  'consent.recorded': ['decision','consent_version'],
  'registration.created': ['to_status'],
  'registration.status_changed': ['from_status','to_status','hold_reason','close_reason','unclassified_count','limit_value','limit_source'],
  'registration.withdrawal_intent': ['from_status'],
  'review.case_opened': ['to_status','hold_reason'],
  'system.worker_run': ['job','checked','succeeded','failed'],
  'admin.created': ['role'], 'admin.role_changed': ['from_role','to_role'],
  'admin.status_changed': ['from_admin_status','admin_status'],
  'admin.user_status_changed': ['from_user_status','user_status'],
  'review.resolution_proposed': ['resolution_id','resolution_outcome'],
  'review.evidence_added': ['resolution_id','evidence_type'],
  'review.resolution_approved': ['resolution_id','resolution_outcome'],
  'review.resolution_rejected': ['resolution_id'],
  'review.resolution_withdrawn': ['resolution_id'],
  'review.resolution_expired': ['resolution_id'],
  'review.sensitive_viewed': ['sensitive_field'], 'security.rbac_denied': ['permission'],
});

export function auditMetadataForEvent(eventType, input = {}) {
  const allowed = new Set(AUDIT_EVENT_METADATA[eventType] ?? []);
  return safeAuditMetadata(Object.fromEntries(Object.entries(input).filter(([key]) => allowed.has(key))));
}

export function canAccess({ isAdmin, isAllowlisted, isBlocked }) { return Boolean(isAdmin || (isAllowlisted && !isBlocked)); }
export function transitionFor(state, action) {
  if (action === 'cancel') return { ok: true, state: SESSION_IDLE };
  if (action === 'register' && state === SESSION_IDLE) return { ok: true, state: SESSION_AWAITING_KEYNO };
  if (action === 'valid_keyno' && state === SESSION_AWAITING_KEYNO) return { ok: true, state: SESSION_AWAITING_KEYNO, sideEffect: 'none' };
  return { ok: false, state };
}
export const auditMetadata = safeAuditMetadata;
export function safeError(_error) { return 'خطایی رخ داد. لطفاً بعداً دوباره تلاش کنید.'; }
