import { table, integer, text, json, index, uniqueIndex, sql } from 'sdk/db';

// UTC seconds are used for persisted timestamps. Telegram IDs remain signed 64-bit
// integers in SQLite. Relationships are plain columns: tgcloud has no foreign keys.
export const users = table('users', {
  id: integer('id').primaryKey({ autoIncrement: true }),
  telegramId: integer('telegram_id').notNull().unique(),
  username: text('username'),
  firstName: text('first_name'),
  lastName: text('last_name'),
  status: text('status').notNull().default('active'),
  createdAt: integer('created_at', { mode: 'timestamp' }).notNull().default(sql`(unixepoch())`),
  lastSeenAt: integer('last_seen_at', { mode: 'timestamp' }).notNull().default(sql`(unixepoch())`),
}, (t) => ({ statusIdx: index('idx_users_status').on(t.status) }));

export const sessions = table('sessions', {
  userId: integer('user_id').primaryKey(),
  state: text('state').notNull().default('idle'),
  activeRequestId: integer('active_request_id'),
  updatedAt: integer('updated_at', { mode: 'timestamp' }).notNull().default(sql`(unixepoch())`),
});

// Security/access record; admins must be explicitly imported/seeded before enablement.
export const admins = table('admins', {
  id: integer('id').primaryKey({ autoIncrement: true }),
  telegramId: integer('telegram_id').notNull().unique(),
  role: text('role').notNull(),
  status: text('status').notNull().default('active'),
  createdAt: integer('created_at', { mode: 'timestamp' }).notNull().default(sql`(unixepoch())`),
});

// These tables are a forward-compatible target shape, not a deployed/imported schema.
// This implementation intentionally creates no live registration rows while Karvar is off.
export const registrationRequests = table('registration_requests', {
  id: integer('id').primaryKey({ autoIncrement: true }),
  publicId: text('public_id').notNull().unique(),
  userId: integer('user_id').notNull(),
  keynoCiphertext: text('keyno_ciphertext'),
  keynoHmac: text('keyno_hmac'),
  status: text('status').notNull(),
  holdReason: text('hold_reason'),
  createdAt: integer('created_at', { mode: 'timestamp' }).notNull().default(sql`(unixepoch())`),
  statusChangedAt: integer('status_changed_at', { mode: 'timestamp' }).notNull().default(sql`(unixepoch())`),
  closedAt: integer('closed_at', { mode: 'timestamp' }),
  metadata: json('metadata'),
}, (t) => ({
  userIdx: index('idx_registration_user').on(t.userId, t.createdAt),
  keynoIdx: index('idx_registration_keyno_hmac').on(t.keynoHmac),
}));

export const subscriptions = table('subscriptions', {
  id: integer('id').primaryKey({ autoIncrement: true }),
  publicId: text('public_id').notNull().unique(),
  userId: integer('user_id').notNull(),
  keynoCiphertext: text('keyno_ciphertext').notNull(),
  keynoHmac: text('keyno_hmac').notNull().unique(),
  mobileCiphertext: text('mobile_ciphertext'),
  city: text('city'),
  createdAt: integer('created_at', { mode: 'timestamp' }).notNull().default(sql`(unixepoch())`),
}, (t) => ({ userIdx: index('idx_subscriptions_user').on(t.userId) }));

export const consents = table('consents', {
  id: integer('id').primaryKey({ autoIncrement: true }),
  publicId: text('public_id').notNull().unique(),
  userId: integer('user_id').notNull(),
  requestId: integer('request_id'),
  textVersion: text('text_version').notNull(),
  decision: text('decision').notNull(),
  decidedAt: integer('decided_at', { mode: 'timestamp' }).notNull(),
  recordedAt: integer('recorded_at', { mode: 'timestamp' }).notNull().default(sql`(unixepoch())`),
}, (t) => ({ userIdx: index('idx_consents_user').on(t.userId, t.recordedAt) }));

export const auditEvents = table('audit_events', {
  id: integer('id').primaryKey({ autoIncrement: true }),
  eventType: text('event_type').notNull(),
  severity: text('severity').notNull().default('info'),
  actorType: text('actor_type').notNull(),
  actorUserId: integer('actor_user_id'),
  actorAdminId: integer('actor_admin_id'),
  subjectUserId: integer('subject_user_id'),
  requestId: integer('request_id'),
  occurredAt: integer('occurred_at', { mode: 'timestamp' }).notNull().default(sql`(unixepoch())`),
  correlationId: text('correlation_id'),
  outcome: text('outcome'),
  metadata: json('metadata'),
}, (t) => ({ typeTimeIdx: index('idx_audit_type_time').on(t.eventType, t.occurredAt) }));

export const reviewCases = table('review_cases', {
  id: integer('id').primaryKey({ autoIncrement: true }),
  requestId: integer('request_id').notNull(),
  state: text('state').notNull(),
  createdAt: integer('created_at', { mode: 'timestamp' }).notNull().default(sql`(unixepoch())`),
  updatedAt: integer('updated_at', { mode: 'timestamp' }).notNull().default(sql`(unixepoch())`),
  metadata: json('metadata'),
}, (t) => ({ requestIdx: index('idx_review_request').on(t.requestId) }));

export const reviewResolutions = table('review_resolutions', {
  id: integer('id').primaryKey({ autoIncrement: true }),
  requestId: integer('request_id').notNull(),
  proposalState: text('proposal_state').notNull(),
  proposedBy: integer('proposed_by').notNull(),
  decidedBy: integer('decided_by'),
  decision: text('decision'),
  createdAt: integer('created_at', { mode: 'timestamp' }).notNull().default(sql`(unixepoch())`),
  decidedAt: integer('decided_at', { mode: 'timestamp' }),
  metadata: json('metadata'),
}, (t) => ({ requestIdx: index('idx_review_resolutions_request').on(t.requestId) }));

export const adminAudit = table('admin_audit', {
  id: integer('id').primaryKey({ autoIncrement: true }),
  adminId: integer('admin_id'),
  action: text('action').notNull(),
  subjectId: integer('subject_id'),
  occurredAt: integer('occurred_at', { mode: 'timestamp' }).notNull().default(sql`(unixepoch())`),
  metadata: json('metadata'),
}, (t) => ({ adminIdx: index('idx_admin_audit_admin_time').on(t.adminId, t.occurredAt) }));

export const allowedUsers = table('allowed_users', {
  telegramId: integer('telegram_id').primaryKey(),
  status: text('status').notNull().default('active'),
  createdAt: integer('created_at', { mode: 'timestamp' }).notNull().default(sql`(unixepoch())`),
});
