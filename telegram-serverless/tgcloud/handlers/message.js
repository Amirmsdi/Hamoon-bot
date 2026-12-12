import { api } from 'sdk';
import { touchUser, isActiveAdmin, isAllowed, isBlocked, stateFor, recordStart, audit, registrationRepository } from '../lib/store.js';
import { beginRegistration, submitKeyno, submitOtp, withdraw } from '../lib/registration.js';
import { COPY, mainMenu, keynoPrompt, cancelOnly } from '../lib/ui.js';
import { normalizeKeyno, normalizeOtp } from '../lib/logic.js';
import { handleAdminText } from '../lib/admin.js';

function command(text) {
  if (typeof text !== 'string') return null;
  const token = text.trim().split(/\s/u, 1)[0].split('@', 1)[0];
  return token.startsWith('/') ? token.toLowerCase() : null;
}
function correlationId(ctx, message) { return String(ctx?.update?.update_id ?? `msg-${message.message_id ?? 0}`); }
function isStale(message) {
  return Number.isFinite(message?.date) && Date.now() - message.date * 1000 > 5 * 60 * 1000;
}
async function reply(chatId, text, markup) {
  return api.sendMessage({ chat_id: chatId, text, ...(markup ? { reply_markup: markup } : {}) });
}

export default async function (message, ctx = {}) {
  const chatId = message?.chat?.id;
  const from = message?.from;
  if (!chatId || !from?.id || message.chat.type !== 'private') return;
  const correlation = correlationId(ctx, message);
  try {
    const admin = await isActiveAdmin(from.id);
    if (!admin && !(await isAllowed(from.id))) {
      await audit('security.access_denied', { correlationId: correlation, metadata: { reason: 'not_allowlisted' } });
      await reply(chatId, COPY.notAllowed);
      return;
    }
    const user = await touchUser(from);
    if (!admin && await isBlocked(user.id)) {
      await audit('security.access_denied', { actorUserId: user.id, correlationId: correlation, metadata: { reason: 'user_blocked' } });
      await reply(chatId, COPY.blocked);
      return;
    }
    if (admin && await handleAdminText(message, admin, ctx)) return;

    const cmd = command(message.text);
    if (cmd === '/start') {
      await recordStart(user.id, user.firstContact, correlation);
      await reply(chatId, user.firstContact ? COPY.welcomeNew : COPY.welcomeBack, mainMenu(Boolean(admin)));
      const state = await stateFor(user.id);
      const hints = {
        awaiting_keyno: [COPY.resumeKeyno, keynoPrompt()],
        awaiting_access_confirmation: [COPY.resumeAccess, cancelOnly()],
        awaiting_otp: [COPY.resumeOtp, cancelOnly()],
      };
      if (hints[state]) await reply(chatId, hints[state][0], hints[state][1]);
      return;
    }
    if (cmd === '/help') { await reply(chatId, COPY.help, backToMenu()); return; }
    if (cmd === '/cancel') {
      const result = await withdraw(registrationRepository, user.id, correlation);
      await reply(chatId, result.result === 'busy' ? COPY.busy : result.result === 'wrong_state' ? COPY.welcomeBack : COPY.cancelled,
        result.result === 'busy' ? cancelOnly() : mainMenu(Boolean(admin)));
      return;
    }
    if (cmd) { await reply(chatId, COPY.unknown, mainMenu(Boolean(admin))); return; }
    if (typeof message.text !== 'string') {
      await reply(chatId, COPY.unsupported, mainMenu(Boolean(admin)));
      return;
    }

    const state = await stateFor(user.id);
    if (state === 'awaiting_keyno') {
      if (isStale(message)) { await reply(chatId, COPY.staleKeyno, keynoPrompt()); return; }
      const parsed = normalizeKeyno(message.text);
      if (!parsed.ok) { await reply(chatId, COPY.invalidKeyno, keynoPrompt()); return; }
      const outcome = await submitKeyno(registrationRepository, user.id, message.text, correlation);
      await reply(chatId, outcome.result === 'stage_disabled' ? COPY.stageDisabled : COPY.genericError,
        outcome.result === 'stage_disabled' ? cancelOnly() : keynoPrompt());
      return;
    }
    if (state === 'awaiting_otp') {
      await api.deleteMessage({ chat_id: chatId, message_id: message.message_id }).catch(() => {});
      if (isStale(message)) { await reply(chatId, COPY.staleOtp, cancelOnly()); return; }
      const parsed = normalizeOtp(message.text);
      if (!parsed.ok) { await reply(chatId, COPY.invalidOtp, cancelOnly()); return; }
      const outcome = await submitOtp(registrationRepository, user.id, message.text, correlation);
      await reply(chatId, outcome.result === 'stage_disabled' ? COPY.stageDisabled : COPY.genericError, cancelOnly());
      return;
    }
    if (message.text) await reply(chatId, COPY.welcomeBack, mainMenu(Boolean(admin)));
    else await reply(chatId, COPY.unsupported, mainMenu(Boolean(admin)));
  } catch {
    // Never log arbitrary exception text: SDK failures may contain request/user data.
    console.error('Hamoon message handler failed');
    await reply(chatId, COPY.genericError).catch(() => {});
  }
}
