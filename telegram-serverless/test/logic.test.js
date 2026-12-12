import test from 'node:test';
import assert from 'node:assert/strict';
import {
  ADMIN_CONSOLE_ENABLED, KARVAR_ENABLED, auditMetadata, auditMetadataForEvent, canAccess, karvarCallAllowed, maskMobile,
  normalizeKeyno, safeError, transitionFor, validCallback,
} from '../tgcloud/lib/logic.js';

test('subscription number normalization preserves Python validation rules', () => {
  assert.deepEqual(normalizeKeyno(' ۰۰۱۲۳ ۴۵ '), { ok: true, value: '12345' });
  assert.equal(normalizeKeyno('۰۰۰').code, 'keyno_all_zero');
  assert.equal(normalizeKeyno('12x').code, 'keyno_not_digits');
  assert.equal(normalizeKeyno('1'.repeat(21)).code, 'keyno_too_long');
  assert.equal(normalizeKeyno('  ').code, 'keyno_empty');
});

test('mobile masking only accepts a well-formed Iranian mobile and hides digits', () => {
  assert.equal(maskMobile('09123456789'), '091****89');
  assert.equal(maskMobile('123'), null);
});

test('callback allow-list rejects forged or oversized callback data', () => {
  assert.equal(validCallback('register'), true);
  assert.equal(validCallback('adm:home'), true);
  assert.equal(validCallback('adm:delete:1'), false);
  assert.equal(validCallback('x'.repeat(65)), false);
});

test('registration state transitions are local and do not create an external side effect', () => {
  assert.deepEqual(transitionFor('idle', 'register'), { ok: true, state: 'awaiting_keyno' });
  assert.deepEqual(transitionFor('awaiting_keyno', 'valid_keyno'), {
    ok: true, state: 'awaiting_keyno', sideEffect: 'none',
  });
  assert.deepEqual(transitionFor('awaiting_keyno', 'cancel'), { ok: true, state: 'idle' });
  assert.equal(transitionFor('idle', 'valid_keyno').ok, false);
});

test('admin bypass and allowlist/block checks match the access gate', () => {
  assert.equal(canAccess({ isAdmin: true, isAllowlisted: false, isBlocked: true }), true);
  assert.equal(canAccess({ isAdmin: false, isAllowlisted: true, isBlocked: false }), true);
  assert.equal(canAccess({ isAdmin: false, isAllowlisted: true, isBlocked: true }), false);
  assert.equal(canAccess({ isAdmin: false, isAllowlisted: false, isBlocked: false }), false);
});

test('audit metadata admits only short safe codes', () => {
  assert.deepEqual(auditMetadata({ reason: 'not_allowlisted', otp: '123456', token: 'secret', note: 'x' }), {
    reason: 'not_allowlisted',
  });
  assert.deepEqual(auditMetadata({ reason: 'r'.repeat(65) }), {});
});

test('Karvar integration is disabled without calling the mocked transport', async () => {
  let calls = 0;
  const mockedFetch = async () => { calls += 1; throw new Error('test sentinel'); };
  assert.equal(KARVAR_ENABLED, false);
  assert.equal(karvarCallAllowed('submit_key'), false);
  assert.equal(karvarCallAllowed('verify_otp'), false);
  if (karvarCallAllowed('verify_otp')) await mockedFetch('https://karvar.invalid');
  assert.equal(calls, 0);
});

test('admin console is fail-closed until secure password and TOTP sessions are implemented', () => {
  assert.equal(ADMIN_CONSOLE_ENABLED, false);
});

test('errors are generic and do not include secret-bearing exception text', () => {
  assert.equal(safeError(new Error('OTP=123456 token=secret')), 'خطایی رخ داد. لطفاً بعداً دوباره تلاش کنید.');
});

test('valid keyno submission is blocked before any repository access while Karvar is disabled', async () => {
  const { submitKeyno } = await import('../tgcloud/lib/registration.js');
  let calls = 0;
  const repo = new Proxy({}, { get: () => async () => { calls += 1; throw new Error('must not be called'); } });
  assert.deepEqual(await submitKeyno(repo, 7, '۱۲۳۴۵', 'update-1'), { result: 'stage_disabled' });
  assert.equal(calls, 0);
});

test('OTP validation never persists, logs or transmits OTP while Karvar is disabled', async () => {
  const { submitOtp } = await import('../tgcloud/lib/registration.js');
  let calls = 0;
  const repo = new Proxy({}, { get: () => async () => { calls += 1; throw new Error('must not be called'); } });
  assert.deepEqual(await submitOtp(repo, 7, '۱۲۳۴۵۶', 'update-2'), { result: 'stage_disabled' });
  assert.equal(calls, 0);
});

test('registration entry checks an existing interactive request and active consent before state change', async () => {
  const { beginRegistration } = await import('../tgcloud/lib/registration.js');
  const calls = [];
  const repo = {
    getSession: async () => ({ state: 'idle' }),
    getInteractiveRequest: async () => null,
    getActiveConsent: async (version) => { calls.push(['consent', version]); return { id: 2, body: 'notice' }; },
    setSession: async (...args) => calls.push(['session', ...args]),
    now: () => new Date(0),
  };
  assert.deepEqual(await beginRegistration(repo, 5, 'inline-1'), { result: 'ok', consentText: 'notice' });
  assert.equal(calls[0][1], 'inline-1');
  assert.equal(calls[1][0], 'session');
});

test('review/admin authorization keeps privileged operations role-gated', async () => {
  const { hasPermission } = await import('../tgcloud/lib/logic.js');
  const { canDecideResolution } = await import('../tgcloud/lib/adminPolicy.js');
  assert.equal(hasPermission('owner', 'admins.manage'), true);
  assert.equal(hasPermission('admin', 'admins.manage'), false);
  assert.equal(hasPermission('support', 'review.decide'), false);
  const proposal = { state: 'pending', proposedByAdminId: 1, requestId: 10, expiresAt: 5000 };
  const request = { id: 10, closedAt: null };
  assert.equal(canDecideResolution({ id: 1, role: 'owner', telegramId: 1 }, proposal, request, 1000).blocker, 'own_proposal');
  assert.equal(canDecideResolution({ id: 2, role: 'owner', telegramId: 2 }, proposal, request, 1000).allowed, true);
});

test('OTP-like and credential metadata keys are always filtered from audit metadata', () => {
  assert.deepEqual(auditMetadata({ reason: 'not_allowlisted', otp: '123456', mobile: '09123456789', keyno: '123', token: 'secret' }), {
    reason: 'not_allowlisted',
  });
});

test('audit metadata is restricted to the event catalog', () => {
  assert.deepEqual(auditMetadataForEvent('security.access_denied', { reason: 'not_allowlisted', to_status: 'verified' }), {
    reason: 'not_allowlisted',
  });
  assert.deepEqual(auditMetadataForEvent('user.first_start', { reason: 'not_allowlisted' }), {});
});
