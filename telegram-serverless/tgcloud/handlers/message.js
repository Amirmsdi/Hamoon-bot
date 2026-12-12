import { api } from 'sdk';
import { touchUser, isActiveAdmin, isAllowed, isBlocked, stateFor, setState, audit } from '../lib/store.js';
import { COPY, mainMenu } from '../lib/ui.js';
import { normalizeKeyno, safeError } from '../lib/logic.js';

function command(text) {
  if (typeof text !== 'string') return null;
  const token = text.trim().split(/\s/u, 1)[0].split('@', 1)[0];
  return token.startsWith('/') ? token.toLowerCase() : null;
}

export default async function (message) {
  const chatId = message?.chat?.id;
  const from = message?.from;
  if (!chatId || !from?.id || message.chat.type !== 'private') return;
  try {
    const admin = await isActiveAdmin(from.id);
    if (!admin && !(await isAllowed(from.id))) {
      await api.sendMessage({ chat_id: chatId, text: 'دسترسی مجاز نیست.' });
      return;
    }
    const user = await touchUser(from);
    if (!admin && await isBlocked(user.id)) {
      await audit('access.denied', user.id, { reason: 'user_blocked' });
      await api.sendMessage({ chat_id: chatId, text: COPY.blocked });
      return;
    }
    const cmd = command(message.text);
    if (cmd === '/start') {
      await setState(user.id, 'idle');
      await audit('telegram.start', user.id, { result: user.firstContact ? 'first_contact' : 'returning' });
      await api.sendMessage({ chat_id: chatId, text: user.firstContact ? COPY.welcome : COPY.back, reply_markup: mainMenu(admin) });
      return;
    }
    if (cmd === '/help') {
      await api.sendMessage({ chat_id: chatId, text: COPY.help, reply_markup: mainMenu(admin) });
      return;
    }
    if (cmd === '/cancel') {
      await setState(user.id, 'idle');
      await audit('registration.cancelled_local', user.id, { result: 'cancelled' });
      await api.sendMessage({ chat_id: chatId, text: COPY.cancelled, reply_markup: mainMenu(admin) });
      return;
    }
    if (cmd) {
      await api.sendMessage({ chat_id: chatId, text: COPY.unknown, reply_markup: mainMenu(admin) });
      return;
    }
    if (await stateFor(user.id) === 'awaiting_keyno') {
      const result = normalizeKeyno(message.text);
      if (!result.ok) {
        await api.sendMessage({ chat_id: chatId, text: COPY.invalid });
        return;
      }
      // Key number is deliberately discarded. No registration row, OTP, request, or
      // external API call is made while the migration safety interlock is off.
      await audit('registration.blocked_karvar_disabled', user.id, { result: 'not_stored' });
      await api.sendMessage({ chat_id: chatId, text: COPY.disabled, reply_markup: mainMenu(admin) });
      return;
    }
    await api.sendMessage({ chat_id: chatId, text: COPY.unknown, reply_markup: mainMenu(admin) });
  } catch (error) {
    console.error('Hamoon message handler failed'); // do not log arbitrary errors/input
    await api.sendMessage({ chat_id: chatId, text: safeError(error) }).catch(() => {});
  }
}
