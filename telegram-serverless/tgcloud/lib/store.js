import { db } from 'sdk';
import { eq } from 'sdk/db';
import { users, sessions, admins, auditEvents, allowedUsers } from '../schema.js';

export async function touchUser(from) {
  const prior = await db.select().from(users).where(eq(users.telegramId, from.id)).get();
  const now = new Date();
  if (prior) {
    await db.update(users).set({
      username: from.username ?? null,
      firstName: from.first_name ?? null,
      lastName: from.last_name ?? null,
      lastSeenAt: now,
    }).where(eq(users.id, prior.id)).run();
    return { ...prior, firstContact: false };
  }
  const [created] = await db.insert(users).values({
    telegramId: from.id,
    username: from.username ?? null,
    firstName: from.first_name ?? null,
    lastName: from.last_name ?? null,
    status: 'active',
    createdAt: now,
    lastSeenAt: now,
  }).returning().run();
  await db.insert(sessions).values({ userId: created.id, state: 'idle', updatedAt: now }).run();
  return { ...created, firstContact: true };
}

export async function isActiveAdmin(telegramId) {
  const row = await db.select().from(admins).where(eq(admins.telegramId, telegramId)).get();
  return Boolean(row && row.status === 'active');
}

export async function isAllowed(telegramId) {
  const row = await db.select().from(allowedUsers).where(eq(allowedUsers.telegramId, telegramId)).get();
  return Boolean(row && row.status === 'active');
}

export async function isBlocked(userId) {
  const row = await db.select().from(users).where(eq(users.id, userId)).get();
  return Boolean(row && row.status === 'blocked');
}

export async function stateFor(userId) {
  const row = await db.select().from(sessions).where(eq(sessions.userId, userId)).get();
  return row?.state ?? 'idle';
}

export async function setState(userId, state) {
  await db.insert(sessions).values({ userId, state, updatedAt: new Date() })
    .onConflictDoUpdate({ target: sessions.userId, set: { state, updatedAt: new Date() } }).run();
}

export async function audit(eventType, actorUserId, metadata = {}) {
  // Whitelist metadata keys and refuse values; never pass user input, OTP or secrets here.
  const allowed = ['reason', 'state', 'result'];
  const clean = Object.fromEntries(Object.entries(metadata).filter(([k, v]) => allowed.includes(k) && typeof v === 'string'));
  await db.insert(auditEvents).values({
    eventType, severity: 'info', actorType: 'user', actorUserId,
    occurredAt: new Date(), metadata: clean,
  }).run();
}
