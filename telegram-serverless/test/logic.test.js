import test from 'node:test';
import assert from 'node:assert/strict';
import {
  KARVAR_ENABLED, auditMetadata, canAccess, karvarCallAllowed, maskMobile,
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
  assert.deepEqual(auditMetadata({ result: 'not_stored', otp: '123456', token: 'secret', note: 'x' }), {
    result: 'not_stored',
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

test('errors are generic and do not include secret-bearing exception text', () => {
  assert.equal(safeError(new Error('OTP=123456 token=secret')), 'خطایی رخ داد. لطفاً بعداً دوباره تلاش کنید.');
});
