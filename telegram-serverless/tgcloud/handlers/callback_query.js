import { api } from 'sdk';
import { touchUser, isActiveAdmin, isAllowed, isBlocked, setState, audit } from '../lib/store.js';
import { COPY, mainMenu } from '../lib/ui.js';
import { validCallback, safeError } from '../lib/logic.js';

export default async function (query) {
  const from = query?.from;
  const chatId = query?.message?.chat?.id;
  if (!from?.id || !chatId || query.message?.chat?.type !== 'private') return;
  try {
    await api.answerCallbackQuery({ callback_query_id: query.id });
    if (!validCallback(query.data)) return;
    const admin = await isActiveAdmin(from.id);
    if (!admin && !(await isAllowed(from.id))) return;
    const user = await touchUser(from);
    if (!admin && await isBlocked(user.id)) {
      await audit('access.denied', user.id, { reason: 'user_blocked' });
      await api.sendMessage({ chat_id: chatId, text: COPY.blocked });
      return;
    }
    if (query.data === 'menu') {
      await api.sendMessage({ chat_id: chatId, text: COPY.back, reply_markup: mainMenu(admin) });
    } else if (query.data === 'help') {
      await api.sendMessage({ chat_id: chatId, text: COPY.help, reply_markup: mainMenu(admin) });
    } else if (query.data === 'register') {
      await setState(user.id, 'awaiting_keyno');
      await audit('registration.started', user.id, { state: 'awaiting_keyno' });
      await api.sendMessage({ chat_id: chatId, text: COPY.askKeyno, reply_markup: { inline_keyboard: [[{ text: 'لغو', callback_data: 'cancel' }]] } });
    } else if (query.data === 'cancel') {
      await setState(user.id, 'idle');
      await audit('registration.cancelled_local', user.id, { result: 'cancelled' });
      await api.sendMessage({ chat_id: chatId, text: COPY.cancelled, reply_markup: mainMenu(admin) });
    } else if (query.data === 'my_subscriptions') {
      await api.sendMessage({ chat_id: chatId, text: 'نمایش اشتراک‌ها تا آماده‌شدن مهاجرت امن پایگاه داده غیرفعال است.', reply_markup: mainMenu(admin) });
    } else if (query.data === 'adm:home' && admin) {
      await api.sendMessage({ chat_id: chatId, text: 'پنل مدیریت در نسخه مهاجرتی فقط برای مدیران فعال است؛ عملیات مدیریتی هنوز مهاجرت نشده است.' });
    }
  } catch (error) {
    console.error('Hamoon callback handler failed');
    await api.sendMessage({ chat_id: chatId, text: safeError(error) }).catch(() => {});
  }
}
