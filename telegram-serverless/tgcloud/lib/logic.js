export const KARVAR_ENABLED = false;
export const SESSION_IDLE = 'idle';
export const SESSION_AWAITING_KEYNO = 'awaiting_keyno';

const DIGITS = new Map([...`۰۱۲۳۴۵۶۷۸۹٠١٢٣٤٥٦٧٨٩`].map((c, i) => [c, String(i % 10)]));

export function toAsciiDigits(value) {
  return [...String(value ?? '')].map((c) => DIGITS.get(c) ?? c).join('');
}

// Preserve Python behavior: Persian/Arabic digits, whitespace removal, leading zero trim,
// digits only, non-zero value, maximum 20 digits. Return no input value in errors.
export function normalizeKeyno(raw) {
  const value = toAsciiDigits(raw).trim().replace(/\s/gu, '');
  if (!value) return { ok: false, code: 'keyno_empty' };
  if (!/^\d+$/u.test(value)) return { ok: false, code: 'keyno_not_digits' };
  const normalized = value.replace(/^0+/u, '');
  if (!normalized) return { ok: false, code: 'keyno_all_zero' };
  if (normalized.length > 20) return { ok: false, code: 'keyno_too_long' };
  return { ok: true, value: normalized };
}

export function maskMobile(raw) {
  if (typeof raw !== 'string') return null;
  const digits = toAsciiDigits(raw).replace(/\s/gu, '');
  if (!/^09\d{9}$/u.test(digits)) return null;
  return `${digits.slice(0, 3)}****${digits.slice(-2)}`;
}

export function validCallback(data) {
  return typeof data === 'string' && data.length > 0 && data.length <= 64
    && /^(menu|help|register|my_subscriptions|cancel|adm:home)$/u.test(data);
}

// Explicit safety gate. No endpoint is implemented or called by this migration.
export function karvarCallAllowed(_operation) {
  return KARVAR_ENABLED;
}

export function safeError(_error) {
  return 'خطایی رخ داد. لطفاً بعداً دوباره تلاش کنید.';
}

export function canAccess({ isAdmin, isAllowlisted, isBlocked }) {
  return Boolean(isAdmin || (isAllowlisted && !isBlocked));
}

export function auditMetadata(input = {}) {
  const allowed = new Set(['reason', 'state', 'result']);
  return Object.fromEntries(Object.entries(input).filter(([key, value]) =>
    allowed.has(key) && typeof value === 'string' && value.length <= 64));
}

export function transitionFor(state, action) {
  if (action === 'cancel') return { ok: true, state: SESSION_IDLE };
  if (action === 'register' && state === SESSION_IDLE) return { ok: true, state: SESSION_AWAITING_KEYNO };
  if (action === 'valid_keyno' && state === SESSION_AWAITING_KEYNO) {
    // The disabled Karvar interlock intentionally leaves the prompt retryable.
    return { ok: true, state: SESSION_AWAITING_KEYNO, sideEffect: 'none' };
  }
  return { ok: false, state };
}
