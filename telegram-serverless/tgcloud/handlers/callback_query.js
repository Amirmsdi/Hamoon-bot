import { api } from 'sdk';
import { touchUser, isActiveAdmin, isAllowed, isBlocked, audit, registrationRepository, listSubscriptions, listHeldRequests } from '../lib/store.js';
import { beginRegistration, confirmAccess, withdraw } from '../lib/registration.js';
import { handleAdminCallback } from '../lib/admin.js';
import { COPY, mainMenu, keynoPrompt, cancelOnly, cancelOrMenu, backToMenu } from '../lib/ui.js';
import { validCallback } from '../lib/logic.js';

const uuidPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/iu;
async function reply(chatId, text, markup) {
  return api.sendMessage({ chat_id: chatId, text, ...(markup ? { reply_markup: markup } : {}) });
}
function correlationId(query, ctx) { return String(ctx?.update?.update_id ?? `callback-${query.id ?? 'unknown'}`); }

export default async function (query, ctx = {}) {
  const from = query?.from;
  const chat = query?.message?.chat;
  const chatId = chat?.id;
  if (!from?.id || !chatId || chat.type !== 'private') return;
  const data = query.data ?? '';
  try {
    if (!validCallback(data)) {
      await api.answerCallbackQuery({ callback_query_id: query.id, text: 'درخواست نامعتبر است.' });
      return;
    }
    const admin = await isActiveAdmin(from.id);
    if (data.startsWith('adm:') && admin) {
      await handleAdminCallback(query, admin, ctx);
      return;
    }
    await api.answerCallbackQuery({ callback_query_id: query.id });
    if (!admin && !(await isAllowed(from.id))) {
      await audit('security.access_denied',{correlationId:correlationId(query,ctx),metadata:{reason:'not_allowlisted'}});
      await reply(chatId, COPY.notAllowed);
      return;
    }
    const user = await touchUser(from);
    if (!admin && await isBlocked(user.id)) {
      await audit('security.access_denied',{actorUserId:user.id,correlationId:correlationId(query,ctx),metadata:{reason:'user_blocked'}});
      await reply(chatId,COPY.blocked);
      return;
    }
    const cid=correlationId(query,ctx);
    if (data === 'menu') {
      await reply(chatId,COPY.welcomeBack,mainMenu(Boolean(admin)));
    } else if (data === 'help') {
      await reply(chatId,COPY.help,backToMenu());
    } else if (data === 'register' || data === 'reg') {
      const result=await beginRegistration(registrationRepository,user.id,'inline-1');
      if(result.result==='ok') {
        await reply(chatId,`${COPY.askKeyno}\n\n${result.consentText}`,keynoPrompt());
      } else if(result.result==='already_in_progress') {
        await reply(chatId,COPY.alreadyInProgress,cancelOrMenu());
      } else {
        await reply(chatId,COPY.consentUnavailable,mainMenu(Boolean(admin)));
      }
    } else if (data === 'keyno_help') {
      await reply(chatId,COPY.keynoHelp,keynoPrompt());
    } else if (data.startsWith('consent:')) {
      // Old consent keyboard from pre-inline-consent chats: it must not accept/decline anything.
      await reply(chatId,COPY.welcomeBack,mainMenu(Boolean(admin)));
    } else if (data.startsWith('acc:yes:')) {
      const publicId=data.slice('acc:yes:'.length);
      if(!uuidPattern.test(publicId))return reply(chatId,COPY.wrongState,backToMenu());
      const result=await confirmAccess(registrationRepository,user.id,publicId,cid);
      await reply(chatId,result.result==='ok'?COPY.askOtp:result.result==='busy'?COPY.busy:COPY.wrongState,result.result==='ok'?cancelOnly():backToMenu());
    } else if (data.startsWith('acc:no:')) {
      const publicId=data.slice('acc:no:'.length);
      if(!uuidPattern.test(publicId))return reply(chatId,COPY.wrongState,backToMenu());
      await reply(chatId,COPY.accessNo,cancelOnly());
    } else if (data === 'cancel') {
      const result=await withdraw(registrationRepository,user.id,cid);
      const text=result.result==='busy'?COPY.busy:result.result==='wrong_state'?COPY.welcomeBack:COPY.cancelled;
      await reply(chatId,text,result.result==='busy'?cancelOnly():mainMenu(Boolean(admin)));
    } else if (data === 'subs' || data === 'my_subscriptions') {
      const subs=await listSubscriptions(user.id);
      const held=await listHeldRequests(user.id);
      const lines=subs.length
        ? [COPY.subscriptionsHeader,...subs.map((s,i)=>`${i+1}. اشتراک ثبت‌شده · ${s.cityName??'—'}`),
          'شماره‌های رمزگذاری‌شده تا آماده‌شدن رمزگشایی سازگار نمایش داده نمی‌شوند.']
        : [COPY.noSubscriptions];
      if(held.length)lines.push('',COPY.pendingHeader,...held.map((r)=>`• ${COPY.pendingStatus[r.status]??r.status}`));
      await reply(chatId,lines.join('\n'),backToMenu());
    } else {
      await reply(chatId,COPY.unknown,mainMenu(Boolean(admin)));
    }
  } catch {
    console.error('Hamoon callback handler failed');
    await reply(chatId,COPY.genericError).catch(()=>{});
  }
}
