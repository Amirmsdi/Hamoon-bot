import { api, db, kv } from 'sdk';
import { and, asc, desc, eq, inArray, ne } from 'sdk/db';
import { users, admins, adminCredentials, registrationRequests, subscriptions, reviewCases, reviewResolutions, reviewEvidence, auditEvents, workerRuns } from '../schema.js';
import { ADMIN_CONSOLE_ENABLED, hasPermission, validCallback, maskKeyno } from './logic.js';
import { audit } from './store.js';

const PREFIX = 'adm:';
const PAGE_SIZE = 8;
const OUTCOMES = ['activation_confirmed','not_registered_confirmed','not_activated_confirmed'];
const EVIDENCE = ['karvar_panel_record','karvar_official_letter','karvar_support_ticket'];
const ROLE_LABELS = { owner: 'مالک', admin: 'مدیر', support: 'پشتیبان', viewer: 'مشاهده‌گر' };
const PERMISSION_ITEMS = [
  ['users.view','👥 کاربران','adm:u:l:0'], ['subscriptions.view','📇 اشتراک‌ها','adm:s:l:0'],
  ['requests.view','📝 درخواست‌های ثبت','adm:r:f'], ['review.view','⚖️ پرونده‌های بررسی','adm:rv:l:0'],
  ['dashboard.view','📊 گزارش‌ها و آمار','adm:st:7'], ['audit.view','🧾 تاریخچه عملیات','adm:a:f'],
  ['admins.view','🛡 ادمین‌ها و نقش‌ها','adm:ad:l'], ['dashboard.view','⚙️ وضعیت سرویس‌ها','adm:sys'],
];

function rows(items) { return { inline_keyboard: items }; }
function button(text, data) { if (data.length > 64) throw new Error('callback_too_long'); return { text, callback_data: data }; }
function homeRow() { return [button('🔙 پنل مدیریت', 'adm:home')]; }
function menuFor(admin) {
  const menu = PERMISSION_ITEMS.filter(([p]) => hasPermission(admin.role, p)).map(([,label,data]) => [button(label,data)]);
  menu.push([button('🏠 منوی کاربری','menu')]);
  return rows(menu);
}
async function send(chatId, text, markup) { return api.sendMessage({ chat_id: chatId, text, ...(markup ? { reply_markup: markup } : {}) }); }
function pageNav(prefix, page, pages) {
  const buttons = [];
  if (page > 0) buttons.push(button('◀️ قبلی', `${prefix}:${page-1}`));
  buttons.push(button(`صفحه ${page+1}/${Math.max(1,pages)}`, 'adm:noop'));
  if (page + 1 < pages) buttons.push(button('بعدی ▶️', `${prefix}:${page+1}`));
  return buttons;
}
function cleanPage(value) { const n = Number.parseInt(value,10); return Number.isInteger(n) && n >= 0 ? Math.min(n,100000) : 0; }
function publicAdminId(telegramId) { return `00000000-0000-4000-8000-${String(telegramId).padStart(12,'0').slice(-12)}`; }
function confirmKey(telegramId) { return `hamoon:admin:confirm:${telegramId}`; }
function inputKey(telegramId) { return `hamoon:admin:input:${telegramId}`; }
async function auditAdmin(admin, action, subjectId = null, metadata = {}) {
  const event = action === 'admin.created' ? action : action;
  await audit(event, { actorAdminId: admin.id, subjectAdminId: subjectId, source: 'admin_bot', metadata });
}
function assertPermission(admin, permission) {
  if (!admin || admin.status !== 'active' || !hasPermission(admin.role,permission)) throw new Error('forbidden');
}
async function openConfirm(admin, chatId, action, args, text) {
  const seq = await kv.incr('hamoon:admin:confirm-seq');
  const token = String(seq).slice(-8).padStart(8,'0');
  await kv.set(confirmKey(admin.telegramId), { token, action, args }, { ttl: 300 });
  await send(chatId, text, rows([[button('✅ تأیید',`adm:ok:${token}`),button('❌ انصراف','adm:no')]]));
}
async function pageRows(table, where, page) {
  const count = await db.$count(table, where);
  const items = await db.select().from(table).where(where).orderBy(desc(table.id)).limit(PAGE_SIZE).offset(page*PAGE_SIZE).all();
  return { items, count, pages: Math.max(1,Math.ceil(count/PAGE_SIZE)) };
}

async function showHome(chatId, admin) {
  await send(chatId, `🛠 پنل مدیریت هامون\nنقش شما: ${ROLE_LABELS[admin.role] ?? admin.role}`, menuFor(admin));
}
async function listUsers(chatId, admin, page) {
  assertPermission(admin,'users.view');
  const pg = await pageRows(users, ne(users.status,'erased'), page);
  const items = pg.items.map((u) => [button(`${u.telegramId ?? '—'} · ${(u.firstName ?? '').slice(0,14)} · ${u.status}`,`adm:u:v:${u.id}`)]);
  items.push([button('🔎 جست‌وجو با Telegram ID','adm:u:s')]);
  items.push(pageNav('adm:u:l',page,pg.pages),homeRow());
  await send(chatId,`👥 کاربران (${pg.count} نفر):`,rows(items));
}
async function viewUser(chatId, admin, id) {
  assertPermission(admin,'users.view');
  const u = await db.select().from(users).where(eq(users.id,Number(id))).get();
  if (!u) return send(chatId,'کاربر پیدا نشد.',rows([homeRow()]));
  const total = await db.$count(auditEvents,eq(auditEvents.subjectUserId,u.id));
  const buttons = [[button('🧾 تاریخچه',`adm:u:h:${u.id}:0`)]];
  if (hasPermission(admin.role,'users.manage')) buttons.push([button(u.status==='blocked'?'رفع مسدودی':'مسدود کردن',`adm:u:${u.status==='blocked'?'ub':'b'}:${u.id}`)]);
  buttons.push(homeRow());
  await send(chatId,`کاربر #${u.id}\nTelegram ID: ${u.telegramId ?? '—'}\nنام: ${u.firstName ?? '—'}\nوضعیت: ${u.status}\nشروع‌ها: ${u.startCount}\nآخرین فعالیت: ${new Date(u.lastSeenAt).toISOString()}\nرویدادها: ${total}`,rows(buttons));
}
async function viewUserHistory(chatId, admin, id, page) {
  assertPermission(admin,'users.view');
  const userId=Number(id); const count=await db.$count(auditEvents,eq(auditEvents.subjectUserId,userId));
  const entries=await db.select().from(auditEvents).where(eq(auditEvents.subjectUserId,userId)).orderBy(desc(auditEvents.occurredAt)).limit(PAGE_SIZE).offset(page*PAGE_SIZE).all();
  const text=entries.map(e=>`${new Date(e.occurredAt).toISOString()} · ${e.eventType} · ${e.outcome ?? '—'}`).join('\n') || 'رویدادی وجود ندارد.';
  await send(chatId,`تاریخچه کاربر #${userId} (${count}):\n${text}`,rows([...pageNav(`adm:u:h:${userId}`,page,Math.ceil(count/PAGE_SIZE)),homeRow()]));
}
async function listSubscriptions(chatId, admin, page) {
  assertPermission(admin,'subscriptions.view');
  const count=await db.$count(subscriptions);
  const items=await db.select().from(subscriptions).orderBy(desc(subscriptions.createdAt)).limit(PAGE_SIZE).offset(page*PAGE_SIZE).all();
  const buttons=items.map(s=>[button(`اشتراک #${s.id} · ${s.listingState}`,`adm:s:v:${s.publicId}`)]);
  buttons.push(pageNav('adm:s:l',page,Math.ceil(count/PAGE_SIZE)),homeRow());
  await send(chatId,`اشتراک‌ها (${count}):\nشماره‌های رمزگذاری‌شده در این نسخه نمایش داده نمی‌شوند.`,rows(buttons));
}
async function viewSubscription(chatId, admin, publicId) {
  assertPermission(admin,'subscriptions.view');
  const s=await db.select().from(subscriptions).where(eq(subscriptions.publicId,publicId)).get();
  if(!s)return send(chatId,'اشتراک پیدا نشد.',rows([homeRow()]));
  await send(chatId,`اشتراک #${s.id}\nوضعیت نمایش: ${s.listingState}\nوضعیت کارور: ${s.karvarState}\nشهر: ${s.cityName ?? '—'}\nشماره به‌دلیل نبود رمزگشایی سازگار در این runtime نمایش داده نمی‌شود.`,rows([homeRow()]));
}
async function requestFilters(chatId, admin) {
  assertPermission(admin,'requests.view');
  const filters=[['open','در جریان'],['review','در بررسی'],['all','همه']].map(([k,l])=>[button(l,`adm:r:l:${k}:0`)]);
  await send(chatId,'فیلتر درخواست‌ها را انتخاب کنید:',rows([...filters,homeRow()]));
}
async function listRequests(chatId, admin, filter, page) {
  assertPermission(admin,'requests.view');
  const states=filter==='review'?['submission_unknown','verification_unknown','needs_review']:filter==='open'?['awaiting_consent','submitting','awaiting_access_confirmation','awaiting_otp','verifying','withdrawn']:null;
  const where=states?inArray(registrationRequests.status,states):undefined;
  const count=await db.$count(registrationRequests,where);
  const items=await db.select().from(registrationRequests).where(where).orderBy(desc(registrationRequests.createdAt)).limit(PAGE_SIZE).offset(page*PAGE_SIZE).all();
  const buttons=items.map(r=>[button(`${r.status} · ${r.publicId.slice(0,8)}`,`adm:r:v:${r.publicId}`)]);
  buttons.push(pageNav(`adm:r:l:${filter}`,page,Math.ceil(count/PAGE_SIZE)),homeRow());
  await send(chatId,`درخواست‌ها (${count})\nشماره اشتراک نمایش داده نمی‌شود؛ داده‌ی رمزگذاری‌شده باقی می‌ماند.`,rows(buttons));
}
async function viewRequest(chatId, admin, publicId) {
  assertPermission(admin,'requests.view');
  const r=await db.select().from(registrationRequests).where(eq(registrationRequests.publicId,publicId)).get();
  if(!r)return send(chatId,'درخواست پیدا نشد.',rows([homeRow()]));
  const buttons=[];
  if(hasPermission(admin.role,'requests.view_sensitive')) buttons.push([button('🔐 نمایش اطلاعات حساس','adm:r:x:'+publicId)]);
  if(hasPermission(admin.role,'review.propose')&&['submission_unknown','verification_unknown','needs_review'].includes(r.status)) buttons.push([button('✍️ پیشنهاد بررسی','adm:r:p:'+publicId)]);
  buttons.push(homeRow());
  await send(chatId,`درخواست ${r.publicId}\nوضعیت: ${r.status}\nدلیل توقف: ${r.holdReason ?? '—'}\nتاریخ ایجاد: ${new Date(r.createdAt).toISOString()}\nاطلاعات حساس فقط پس از تکمیل رمزنگاری سازگار قابل نمایش است.`,rows(buttons));
}
async function listReviews(chatId, admin, page) {
  assertPermission(admin,'review.view');
  const count=await db.$count(reviewCases);
  const items=await db.select().from(reviewCases).orderBy(desc(reviewCases.openedAt)).limit(PAGE_SIZE).offset(page*PAGE_SIZE).all();
  const buttons=[];
  for(const c of items){
    const r=await db.select().from(registrationRequests).where(eq(registrationRequests.id,c.requestId)).get();
    if(r)buttons.push([button(`${r.status} · درخواست #${r.id}`,`adm:rv:v:${r.publicId}`)]);
  }
  buttons.push(pageNav('adm:rv:l',page,Math.ceil(count/PAGE_SIZE)),homeRow());
  await send(chatId,`پرونده‌های بررسی (${count}):`,rows(buttons));
}
async function viewReview(chatId, admin, publicId) {
  assertPermission(admin,'review.view');
  const r=await db.select().from(registrationRequests).where(eq(registrationRequests.publicId,publicId)).get();
  if(!r || !['submission_unknown','verification_unknown','needs_review'].includes(r.status))return send(chatId,'پرونده پیدا نشد یا دیگر در صف نیست.',rows([homeRow()]));
  const proposals=await db.select().from(reviewResolutions).where(eq(reviewResolutions.requestId,r.id)).orderBy(desc(reviewResolutions.proposedAt)).all();
  const text=proposals.map(p=>`پیشنهاد ${p.publicId.slice(0,8)} · ${p.outcome} · ${p.state}`).join('\n') || 'هنوز پیشنهادی ثبت نشده است.';
  const buttons=[];
  if(hasPermission(admin.role,'review.propose'))buttons.push([button('✍️ ایجاد پیشنهاد','adm:r:p:'+publicId)]);
  buttons.push(homeRow());
  await send(chatId,`پرونده درخواست #${r.id}\nوضعیت: ${r.status}\nدلیل: ${r.holdReason ?? '—'}\n${text}\nمراجع و یادداشت‌ها رمزگذاری‌شده‌اند.`,rows(buttons));
}
async function showStats(chatId, admin, days) {
  assertPermission(admin,'dashboard.view');
  const [userCount,subCount,reqCount,reviewCount,blocked]=await Promise.all([
    db.$count(users),db.$count(subscriptions),db.$count(registrationRequests),db.$count(reviewCases),db.$count(users,eq(users.status,'blocked')),
  ]);
  await send(chatId,`گزارش ${days} روزه\nکاربران: ${userCount}\nاشتراک‌ها: ${subCount}\nدرخواست‌ها: ${reqCount}\nپرونده‌های بررسی: ${reviewCount}\nمسدود: ${blocked}`,rows([homeRow()]));
}
async function listAudit(chatId, admin, category, days, page) {
  assertPermission(admin,'audit.view');
  const count=await db.$count(auditEvents);
  const items=await db.select().from(auditEvents).orderBy(desc(auditEvents.occurredAt)).limit(PAGE_SIZE).offset(page*PAGE_SIZE).all();
  const text=items.map(e=>`${new Date(e.occurredAt).toISOString()} · ${e.eventType} · ${e.outcome ?? '—'}`).join('\n') || 'رویدادی وجود ندارد.';
  await send(chatId,`رخدادهای حسابرسی (${count})\n${text}`,rows([...pageNav(`adm:a:l:${category}:${days}`,page,Math.ceil(count/PAGE_SIZE)),homeRow()]));
}
async function listAdmins(chatId, admin) {
  assertPermission(admin,'admins.view');
  const items=await db.select().from(admins).orderBy(asc(admins.username)).all();
  const buttons=items.map(a=>[button(`${a.displayName} · ${ROLE_LABELS[a.role] ?? a.role} · ${a.status}`,`adm:ad:v:${a.publicId}`)]);
  if(admin.role==='owner')buttons.push([button('➕ افزودن ادمین','adm:ad:n')]);
  buttons.push(homeRow());
  await send(chatId,`ادمین‌ها (${items.length}):`,rows(buttons));
}
async function viewAdmin(chatId, actor, publicId) {
  assertPermission(actor,'admins.view');
  const target=await db.select().from(admins).where(eq(admins.publicId,publicId)).get();
  if(!target)return send(chatId,'ادمین پیدا نشد.',rows([homeRow()]));
  const buttons=[];
  if(actor.role==='owner'&&target.id!==actor.id){
    for(const role of ['owner','admin','support','viewer'])buttons.push([button(`نقش: ${ROLE_LABELS[role]}`,`adm:ad:r:${target.publicId}:${role}`)]);
    buttons.push([button(target.status==='active'?'غیرفعال‌کردن':'فعال‌کردن',`adm:ad:${target.status==='active'?'d':'e'}:${target.publicId}`)]);
  }
  buttons.push(homeRow());
  await send(chatId,`ادمین ${target.displayName}\nشناسه: ${target.publicId}\nTelegram ID: ${target.telegramId ?? '—'}\nنقش: ${ROLE_LABELS[target.role] ?? target.role}\nوضعیت: ${target.status}`,rows(buttons));
}
async function systemStatus(chatId, admin) {
  assertPermission(admin,'dashboard.view');
  const runs=await db.select().from(workerRuns).orderBy(desc(workerRuns.startedAt)).limit(10).all();
  const [open,review]=await Promise.all([
    db.$count(registrationRequests,inArray(registrationRequests.status,['awaiting_consent','submitting','awaiting_access_confirmation','awaiting_otp','verifying'])),
    db.$count(reviewCases),
  ]);
  await send(chatId,`وضعیت سرویس\nKarvar: غیرفعال\nدرخواست‌های فعال: ${open}\nپرونده‌های بررسی: ${review}\nآخرین worker: ${runs[0] ? `${runs[0].job} / ${runs[0].status}` : 'هنوز اجرا نشده'}`,rows([homeRow()]));
}

async function confirmAction(chatId, admin, token) {
  const item=await kv.get(confirmKey(admin.telegramId));
  if(!item||item.token!==token)return send(chatId,'درخواست تأیید منقضی یا نامعتبر است.',rows([homeRow()]));
  await kv.delete(confirmKey(admin.telegramId));
  if(item.action==='block_user'){
    assertPermission(admin,'users.manage');
    const target=await db.select().from(users).where(eq(users.id,item.args.userId)).get();
    if(!target)return send(chatId,'کاربر پیدا نشد.',rows([homeRow()]));
    await db.update(users).set({status:item.args.blocked?'blocked':'active',updatedAt:new Date()}).where(eq(users.id,target.id)).run();
    await audit('admin.user_status_changed',{actorAdminId:admin.id,subjectUserId:target.id,source:'admin_bot',metadata:{from_user_status:target.status,user_status:item.args.blocked?'blocked':'active'}});
    return send(chatId,item.args.blocked?'کاربر مسدود شد.':'مسدودی کاربر برداشته شد.',rows([homeRow()]));
  }
  if(item.action==='create_admin'){
    if(admin.role!=='owner')throw new Error('forbidden');
    const telegramId=item.args.telegramId;
    if(await db.select().from(admins).where(eq(admins.telegramId,telegramId)).get())return send(chatId,'این کاربر از قبل ادمین است.',rows([homeRow()]));
    const now=new Date();
    const [created]=await db.insert(admins).values({publicId:publicAdminId(telegramId),username:`tg${telegramId}`,displayName:`tg${telegramId}`,telegramId,role:item.args.role,status:'active',createdByAdminId:admin.id,roleChangedAt:now,roleChangedByAdminId:admin.id,statusChangedAt:now,statusChangedByAdminId:admin.id,createdAt:now,updatedAt:now}).returning().run();
    await auditAdmin(admin,'admin.created',created.id,{role:item.args.role});
    return send(chatId,'ادمین اضافه شد. TOTP و اطلاعات ورود هنوز باید از مسیر امن bootstrap شود.',rows([homeRow()]));
  }
  if(item.action==='change_admin'){
    if(admin.role!=='owner')throw new Error('forbidden');
    const target=await db.select().from(admins).where(eq(admins.publicId,item.args.publicId)).get();
    if(!target||target.id===admin.id)return send(chatId,'تغییر این ادمین مجاز نیست.',rows([homeRow()]));
    const now=new Date();
    const set=item.args.role?{role:item.args.role,roleChangedAt:now,roleChangedByAdminId:admin.id,updatedAt:now}:{status:item.args.status,statusChangedAt:now,statusChangedByAdminId:admin.id,updatedAt:now};
    await db.update(admins).set(set).where(eq(admins.id,target.id)).run();
    await auditAdmin(item.args.role?'admin.role_changed':'admin.status_changed',target.id,
      item.args.role?{from_role:target.role,to_role:item.args.role}:{from_admin_status:target.status,admin_status:item.args.status});
    return send(chatId,'تغییر ادمین ثبت شد.',rows([homeRow()]));
  }
  return send(chatId,'این عملیات در نسخه Serverless هنوز تکمیل نشده است.',rows([homeRow()]));
}

export async function handleAdminCallback(query, admin, ctx={}) {
  const chatId=query?.message?.chat?.id;
  if(!chatId||!admin)return false;
  const data=query.data??'';
  if(!validCallback(data)||!data.startsWith(PREFIX))return false;
  await api.answerCallbackQuery({callback_query_id:query.id});
  if (!ADMIN_CONSOLE_ENABLED) {
    await send(chatId,'پنل مدیریت در نسخهٔ Serverless تا آماده‌شدن ورود امن و تأیید دومرحله‌ای غیرفعال است.',rows([button('🏠 منوی کاربری','menu')]));
    return true;
  }
  const p=data.slice(PREFIX.length).split(':');
  const [head,op,...args]=p;
  try {
    if(head==='home')return await showHome(chatId,admin);
    if(head==='noop')return;
    if(head==='no'){await kv.delete(confirmKey(admin.telegramId));await kv.delete(inputKey(admin.telegramId));return send(chatId,'عملیات لغو شد.',rows([homeRow()]));}
    if(head==='ok')return await confirmAction(chatId,admin,op);
    if(head==='u'&&op==='l')return await listUsers(chatId,admin,cleanPage(args[0]));
    if(head==='u'&&op==='v')return await viewUser(chatId,admin,args[0]);
    if(head==='u'&&op==='h')return await viewUserHistory(chatId,admin,args[0],cleanPage(args[1]));
    if(head==='u'&&['b','ub'].includes(op)){
      assertPermission(admin,'users.manage');
      return openConfirm(admin,chatId,'block_user',{userId:Number(args[0]),blocked:op==='b'},`تغییر وضعیت کاربر #${args[0]} تأیید شود؟`);
    }
    if(head==='u'&&op==='s'){
      assertPermission(admin,'users.view'); await kv.set(inputKey(admin.telegramId),{kind:'user_search'},{ttl:300});
      return send(chatId,'Telegram ID کاربر را بفرستید:',rows([[button('❌ انصراف','adm:no')]]));
    }
    if(head==='s'&&op==='l')return await listSubscriptions(chatId,admin,cleanPage(args[0]));
    if(head==='s'&&op==='v')return await viewSubscription(chatId,admin,args[0]);
    if(head==='r'&&op==='f')return await requestFilters(chatId,admin);
    if(head==='r'&&op==='l')return await listRequests(chatId,admin,args[0],cleanPage(args[1]));
    if(head==='r'&&op==='v')return await viewRequest(chatId,admin,args[0]);
    if(head==='r'&&op==='x'){
      assertPermission(admin,'requests.view_sensitive');
      return send(chatId,'نمایش اطلاعات رمزگذاری‌شده در این runtime تا زمان بررسی رمزنگاری سازگار بسته است.',rows([homeRow()]));
    }
    if(head==='r'&&op==='p'){
      assertPermission(admin,'review.propose');
      return send(chatId,'پیشنهاد بررسی به یادداشت و مدرک رمزگذاری‌شده نیاز دارد. این بخش پس از تأمین رمزنگاری امن تکمیل می‌شود؛ داده‌ای ذخیره نشد.',rows([homeRow()]));
    }
    if(head==='rv'&&op==='l')return await listReviews(chatId,admin,cleanPage(args[0]));
    if(head==='rv'&&op==='v')return await viewReview(chatId,admin,args[0]);
    if(head==='rv'&&['a','j'].includes(op)){
      assertPermission(admin,'review.decide');
      return send(chatId,'تصمیم دوادمینه به اعتبارسنجی TOTP و نشست یک‌بارمصرف نیاز دارد؛ در نسخهٔ فعلی غیرفعال است و تغییری اعمال نشد.',rows([homeRow()]));
    }
    if(head==='st')return await showStats(chatId,admin,cleanPage(op));
    if(head==='a'&&op==='f')return await listAudit(chatId,admin,'all',7,0);
    if(head==='a'&&op==='l')return await listAudit(chatId,admin,args[0],cleanPage(args[1]),cleanPage(args[2]));
    if(head==='ad'&&op==='l')return await listAdmins(chatId,admin);
    if(head==='ad'&&op==='v')return await viewAdmin(chatId,admin,args[0]);
    if(head==='ad'&&op==='n'){
      if(admin.role!=='owner')throw new Error('forbidden');
      await kv.set(inputKey(admin.telegramId),{kind:'admin_new'},{ttl:300});
      return send(chatId,'Telegram ID ادمین جدید را بفرستید:',rows([[button('❌ انصراف','adm:no')]]));
    }
    if(head==='ad'&&op==='nr'){
      if(admin.role!=='owner')throw new Error('forbidden');
      const telegramId=Number(args[0]),role=args[1];
      if(!Number.isSafeInteger(telegramId)||telegramId<=0||!['owner','admin','support','viewer'].includes(role))throw new Error('invalid_input');
      return openConfirm(admin,chatId,'create_admin',{telegramId,role},`Telegram ${telegramId} با نقش ${ROLE_LABELS[role]} اضافه شود؟`);
    }
    if(head==='ad'&&['r','d','e'].includes(op)){
      if(admin.role!=='owner')throw new Error('forbidden');
      const publicId=args[0]; const next=op==='r'?{role:args[1]}:{status:op==='d'?'disabled':'active'};
      if(next.role&&!['owner','admin','support','viewer'].includes(next.role))throw new Error('invalid_input');
      return openConfirm(admin,chatId,'change_admin',{publicId,...next},'تغییر ادمین تأیید شود؟');
    }
    if(head==='sys')return await systemStatus(chatId,admin);
    await send(chatId,'درخواست مدیریتی معتبر نیست.',rows([homeRow()]));
  } catch (error) {
    if(error?.message==='forbidden') await send(chatId,'مجوز این عملیات را ندارید.',rows([homeRow()]));
    else { console.error('Hamoon admin callback failed'); await send(chatId,'عملیات انجام نشد.',rows([homeRow()])); }
  }
}

export async function handleAdminText(message, admin, ctx={}) {
  if (!ADMIN_CONSOLE_ENABLED) return false;
  const pending=await kv.get(inputKey(admin.telegramId));
  if(!pending)return false;
  const chatId=message?.chat?.id;
  if(!chatId)return true;
  const raw=String(message.text??'').trim();
  await kv.delete(inputKey(admin.telegramId));
  if(['user_search','sub_search','reference','note','totp'].includes(pending.kind)){
    await api.deleteMessage({chat_id:chatId,message_id:message.message_id}).catch(()=>{});
  }
  try {
    if(pending.kind==='user_search'){
      assertPermission(admin,'users.view');
      if(!/^\d{1,15}$/u.test(raw))return send(chatId,'Telegram ID باید فقط عدد باشد.',rows([homeRow()]));
      const u=await db.select().from(users).where(eq(users.telegramId,Number(raw))).get();
      if(!u)return send(chatId,'کاربر پیدا نشد.',rows([homeRow()]));
      return send(chatId,`کاربر #${u.id} پیدا شد.`,rows([[button('👤 مشاهده',`adm:u:v:${u.id}`)],homeRow()]));
    }
    if(pending.kind==='admin_new'){
      if(admin.role!=='owner')throw new Error('forbidden');
      if(!/^\d{1,15}$/u.test(raw)||Number(raw)<=0)return send(chatId,'Telegram ID معتبر نیست.',rows([homeRow()]));
      const roles=['owner','admin','support','viewer'].map(role=>[button(ROLE_LABELS[role],`adm:ad:nr:${Number(raw)}:${role}`)]);
      return send(chatId,'نقش ادمین جدید را انتخاب کنید:',rows([...roles,[button('❌ انصراف','adm:no')]]));
    }
    // Search by sensitive subscription number and review inputs stay disabled until
    // encrypted lookup/storage and TOTP are available; delete the message and discard it.
    return send(chatId,'این ورودی تا تکمیل رمزنگاری امن پذیرفته یا ذخیره نمی‌شود.',rows([homeRow()]));
  } catch {
    return send(chatId,'مجوز یا ورودی معتبر نیست.',rows([homeRow()]));
  }
}
