import { table, integer, text, blob, json, index, unique, uniqueIndex, check, sql } from 'sdk/db';

// Schema counterpart to PostgreSQL migrations 0001–0013. PostgreSQL identities become
// SQLite integer keys; UUIDs stay canonical text; timestamps are UTC epoch milliseconds;
// bytea stays BLOB; JSONB/text[] are JSON TEXT. Foreign keys/triggers/roles/partitions
// cannot be declared on this platform, so services enforce those invariants explicitly.

export const auditMetadataKeys = table('audit_metadata_keys', {
  key: text('key').primaryKey(), valueType: text('value_type').notNull(),
  enumValues: json('enum_values'), intMin: integer('int_min'), intMax: integer('int_max'),
  maxItems: integer('max_items'),
});

export const auditEventTypes = table('audit_event_types', {
  code: text('code').primaryKey(), category: text('category').notNull(),
  defaultSeverity: text('default_severity').notNull(),
  allowedMetadataKeys: json('allowed_metadata_keys').notNull().default([]),
  userVisible: integer('user_visible', { mode: 'boolean' }).notNull().default(false),
  introducedAt: integer('introduced_at', { mode: 'timestamp_ms' }).notNull().default(sql`(unixepoch() * 1000)`),
});

export const consentTexts = table('consent_texts', {
  id: integer('id').primaryKey({ autoIncrement: true }), kind: text('kind').notNull(),
  version: text('version').notNull(), body: text('body').notNull(), bodySha256: blob('body_sha256'),
  publishedAt: integer('published_at', { mode: 'timestamp_ms' }).notNull().default(sql`(unixepoch() * 1000)`),
  retiredAt: integer('retired_at', { mode: 'timestamp_ms' }),
}, (t) => ({
  kindVersion: unique('uq_consent_texts_kind_version').on(t.kind, t.version),
  active: uniqueIndex('uq_consent_texts_one_active').on(t.kind).where(sql`retired_at IS NULL`),
}));

export const users = table('users', {
  id: integer('id').primaryKey({ autoIncrement: true }),
  telegramId: integer('telegram_id').unique(), firstName: text('first_name'), lastName: text('last_name'),
  username: text('username'), languageCode: text('language_code'), status: text('status').notNull().default('active'),
  erasedAt: integer('erased_at', { mode: 'timestamp_ms' }), startCount: integer('start_count').notNull().default(0),
  firstSeenAt: integer('first_seen_at', { mode: 'timestamp_ms' }).notNull().default(sql`(unixepoch() * 1000)`),
  lastSeenAt: integer('last_seen_at', { mode: 'timestamp_ms' }).notNull().default(sql`(unixepoch() * 1000)`),
  createdAt: integer('created_at', { mode: 'timestamp_ms' }).notNull().default(sql`(unixepoch() * 1000)`),
  updatedAt: integer('updated_at', { mode: 'timestamp_ms' }).notNull().default(sql`(unixepoch() * 1000)`),
}, (t) => ({
  usernameIdx: index('idx_users_username').on(sql`lower(${t.username})`).where(sql`username IS NOT NULL`),
  lastSeenIdx: index('idx_users_last_seen_at').on(t.lastSeenAt),
  statusCheck: check('ck_users_status', sql`${t.status} IN ('active','blocked','erased')`),
  startCountCheck: check('ck_users_start_count', sql`${t.startCount} >= 0`),
  telegramIdCheck: check('ck_users_telegram_id', sql`${t.telegramId} IS NULL OR ${t.telegramId} > 0`),
}));

export const sessions = table('user_sessions', {
  userId: integer('user_id').primaryKey(), state: text('state').notNull().default('idle'),
  activeRequestId: integer('active_request_id'), consentTextId: integer('consent_text_id'),
  consentAcceptedAt: integer('consent_accepted_at', { mode: 'timestamp_ms' }),
  createdAt: integer('created_at', { mode: 'timestamp_ms' }).notNull().default(sql`(unixepoch() * 1000)`),
  updatedAt: integer('updated_at', { mode: 'timestamp_ms' }).notNull().default(sql`(unixepoch() * 1000)`),
}, (t) => ({
  stateCheck: check('ck_user_sessions_state', sql`${t.state} IN ('idle','awaiting_consent','awaiting_keyno','awaiting_access_confirmation','awaiting_otp')`),
}));

export const registrationRequests = table('registration_requests', {
  id: integer('id').primaryKey({ autoIncrement: true }), publicId: text('public_id').notNull().unique(),
  userId: integer('user_id').notNull(), keynoHmac: blob('keyno_hmac').notNull(),
  keynoHmacKeyVersion: integer('keyno_hmac_key_version').notNull(), keynoEnc: blob('keyno_enc').notNull(),
  keynoKeyVersion: integer('keyno_key_version').notNull(),
  status: text('status').notNull(), holdReason: text('hold_reason'), closeReason: text('close_reason'),
  mobileEnc: blob('mobile_enc'), mobileKeyVersion: integer('mobile_key_version'), cityName: text('city_name'), usageType: text('usage_type'),
  verifyCallCount: integer('verify_call_count').notNull().default(0),
  verifyNotSentCount: integer('verify_not_sent_count').notNull().default(0),
  otpFailedCount: integer('otp_failed_count').notNull().default(0),
  botUnclassifiedVerifyRejections: integer('bot_unclassified_verify_rejections').notNull().default(0),
  lastHttpStatus: integer('last_http_status'), submitHttpTimeoutApplied: integer('submit_http_timeout_applied'),
  pendingMarginApplied: integer('pending_margin_applied'), submittedAt: integer('submitted_at', { mode: 'timestamp_ms' }),
  serverExpiresAt: integer('server_expires_at', { mode: 'timestamp_ms' }),
  inflightStartedAt: integer('inflight_started_at', { mode: 'timestamp_ms' }),
  accessConfirmedAt: integer('access_confirmed_at', { mode: 'timestamp_ms' }),
  verifiedAt: integer('verified_at', { mode: 'timestamp_ms' }),
  userWithdrewAt: integer('user_withdrew_at', { mode: 'timestamp_ms' }),
  closedAt: integer('closed_at', { mode: 'timestamp_ms' }),
  lastActivityAt: integer('last_activity_at', { mode: 'timestamp_ms' }).notNull().default(sql`(unixepoch() * 1000)`),
  statusChangedAt: integer('status_changed_at', { mode: 'timestamp_ms' }).notNull().default(sql`(unixepoch() * 1000)`),
  createdAt: integer('created_at', { mode: 'timestamp_ms' }).notNull().default(sql`(unixepoch() * 1000)`),
  updatedAt: integer('updated_at', { mode: 'timestamp_ms' }).notNull().default(sql`(unixepoch() * 1000)`),
}, (t) => ({
  userCreated: index('ix_req_user_created').on(t.userId, t.createdAt),
  keynoCreated: index('ix_req_keyno_created').on(t.keynoHmac, t.createdAt),
  expiry: index('ix_req_expiry').on(t.serverExpiresAt).where(sql`server_expires_at IS NOT NULL`),
  review: index('ix_req_review_queue').on(t.status, t.statusChangedAt).where(sql`status IN ('submission_unknown','verification_unknown','needs_review')`),
  openNumber: uniqueIndex('uq_req_u1_keyno_open').on(t.keynoHmac).where(sql`status IN ('awaiting_consent','submitting','awaiting_access_confirmation','awaiting_otp','verifying','submission_unknown','withdrawn','verification_unknown','needs_review')`),
  interactiveUser: uniqueIndex('uq_req_u2_user_interactive').on(t.userId).where(sql`status IN ('awaiting_consent','submitting','awaiting_access_confirmation','awaiting_otp','verifying')`),
  statusCheck: check('ck_registration_requests_status', sql`${t.status} IN ('awaiting_consent','submitting','awaiting_access_confirmation','awaiting_otp','verifying','submission_unknown','withdrawn','verification_unknown','needs_review','verified','failed','expired','cancelled')`),
  keynoHmacLength: check('ck_registration_requests_hmac_length', sql`length(${t.keynoHmac}) = 32`),
  keynoEnvelopeLength: check('ck_registration_requests_keyno_envelope', sql`length(${t.keynoEnc}) = 52`),
  mobileEnvelopeLength: check('ck_registration_requests_mobile_envelope', sql`${t.mobileEnc} IS NULL OR length(${t.mobileEnc}) = 42`),
  counters: check('ck_registration_requests_counters', sql`${t.verifyCallCount} >= 0 AND ${t.verifyNotSentCount} >= 0 AND ${t.verifyNotSentCount} <= ${t.verifyCallCount} AND ${t.otpFailedCount} = 0 AND ${t.botUnclassifiedVerifyRejections} BETWEEN 0 AND 3`),
  inflight: check('ck_registration_requests_inflight', sql`(${t.inflightStartedAt} IS NOT NULL) = (${t.status} IN ('submitting','verifying'))`),
  mobilePresence: check('ck_registration_requests_mobile_presence', sql`(${t.mobileEnc} IS NOT NULL) = (${t.status} IN ('awaiting_access_confirmation','awaiting_otp','verifying'))`),
  reviewHold: check('ck_registration_requests_review_hold', sql`(${t.holdReason} IS NOT NULL) = (${t.status} IN ('submission_unknown','verification_unknown','needs_review'))`),
  terminalClosedAt: check('ck_registration_requests_terminal_closed_at', sql`(${t.status} IN ('verified','failed','expired','cancelled')) = (${t.closedAt} IS NOT NULL)`),
  terminalCloseReason: check('ck_registration_requests_terminal_close_reason', sql`(${t.status} IN ('verified','failed','expired','cancelled')) = (${t.closeReason} IS NOT NULL)`),
  keynoVersion: check('ck_registration_requests_keyno_version', sql`${t.keynoKeyVersion} BETWEEN 1 AND 32767 AND ${t.keynoHmacKeyVersion} BETWEEN 1 AND 32767`),
  mobileVersion: check('ck_registration_requests_mobile_version', sql`(${t.mobileEnc} IS NOT NULL) = (${t.mobileKeyVersion} IS NOT NULL) AND (${t.mobileKeyVersion} IS NULL OR ${t.mobileKeyVersion} BETWEEN 1 AND 32767)`),
}));

export const consents = table('consents', {
  id: integer('id').primaryKey({ autoIncrement: true }), userId: integer('user_id').notNull(),
  consentTextId: integer('consent_text_id').notNull(), kind: text('kind').notNull(),
  requestId: integer('request_id'), decision: text('decision').notNull(),
  decidedAt: integer('decided_at', { mode: 'timestamp_ms' }).notNull(),
  recordedAt: integer('recorded_at', { mode: 'timestamp_ms' }).notNull().default(sql`(unixepoch() * 1000)`),
}, (t) => ({
  oneAccepted: uniqueIndex('uq_consents_one_accept').on(t.requestId).where(sql`decision = 'accepted'`),
  userTime: index('ix_consents_user').on(t.userId, t.recordedAt),
  kindCheck: check('ck_consents_kind', sql`${t.kind} = 'registration'`),
  decisionCheck: check('ck_consents_decision', sql`${t.decision} IN ('accepted','declined')`),
  acceptBound: check('ck_consents_accept_bound', sql`(${t.decision} = 'accepted') = (${t.requestId} IS NOT NULL)`),
  timeOrder: check('ck_consents_time_order', sql`${t.decidedAt} <= ${t.recordedAt}`),
}));

export const subscriptions = table('subscriptions', {
  id: integer('id').primaryKey({ autoIncrement: true }), publicId: text('public_id').notNull().unique(),
  keynoHmac: blob('keyno_hmac').notNull().unique(), keynoHmacKeyVersion: integer('keyno_hmac_key_version').notNull(),
  keynoEnc: blob('keyno_enc').notNull(), keynoKeyVersion: integer('keyno_key_version').notNull(),
  ownerUserId: integer('owner_user_id').notNull(), originRequestId: integer('origin_request_id').notNull(),
  karvarState: text('karvar_state').notNull(), karvarStateSource: text('karvar_state_source').notNull(),
  karvarStateAt: integer('karvar_state_at', { mode: 'timestamp_ms' }).notNull(), ownershipBasis: text('ownership_basis').notNull(),
  listingState: text('listing_state').notNull().default('listed'),
  listingChangedAt: integer('listing_changed_at', { mode: 'timestamp_ms' }).notNull().default(sql`(unixepoch() * 1000)`), cityName: text('city_name'), usageType: text('usage_type'),
  createdAt: integer('created_at', { mode: 'timestamp_ms' }).notNull().default(sql`(unixepoch() * 1000)`),
  updatedAt: integer('updated_at', { mode: 'timestamp_ms' }).notNull().default(sql`(unixepoch() * 1000)`),
}, (t) => ({
  ownerCreated: index('ix_subscriptions_owner_created').on(t.ownerUserId, t.listingState, t.createdAt),
  hmacLength: check('ck_subscriptions_hmac_length', sql`length(${t.keynoHmac}) = 32`),
  keynoEnvelopeLength: check('ck_subscriptions_keyno_envelope', sql`length(${t.keynoEnc}) = 52`),
  listing: check('ck_subscriptions_listing', sql`${t.listingState} IN ('listed','hidden_by_user','hidden_by_admin')`),
  immutableKarvarState: check('ck_subscriptions_karvar_state', sql`${t.karvarState} = 'activated' AND ${t.karvarStateSource} IN ('verify_otp_response','review_resolution') AND ${t.ownershipBasis} IN ('otp_verified_by_bot','otp_submitted_review_confirmed')`),
}));

export const reviewCases = table('review_cases', {
  requestId: integer('request_id').primaryKey(), openedAt: integer('opened_at', { mode: 'timestamp_ms' }).notNull(),
  openedStatus: text('opened_status').notNull(), openedHoldReason: text('opened_hold_reason').notNull(),
  txId: text('tx_id'),
});

export const karvarApiCalls = table('karvar_api_calls', {
  id: integer('id').primaryKey({ autoIncrement: true }), requestId: integer('request_id'), endpoint: text('endpoint').notNull(),
  transportPhase: text('transport_phase').notNull(), outcomeClass: text('outcome_class').notNull(),
  exceptionClass: text('exception_class'), httpStatus: integer('http_status'), contentTypeClass: text('content_type_class'),
  bodySizeBucket: text('body_size_bucket'), jsonShape: text('json_shape'), jsonTopLevelKeys: json('json_top_level_keys'),
  jsonUnlistedKeyCount: integer('json_unlisted_key_count'), latencyMs: integer('latency_ms').notNull(),
  codeExtraction: text('code_extraction').notNull().default('not_attempted'), correlationId: text('correlation_id').notNull().unique(),
  startedAt: integer('started_at', { mode: 'timestamp_ms' }).notNull(),
  finishedAt: integer('finished_at', { mode: 'timestamp_ms' }).notNull(),
  recordedAt: integer('recorded_at', { mode: 'timestamp_ms' }).notNull().default(sql`(unixepoch() * 1000)`),
}, (t) => ({ requestTime: index('ix_kac_request').on(t.requestId, t.startedAt), endpointTime: index('ix_kac_endpoint_time').on(t.endpoint, t.startedAt) }));

export const workerRuns = table('worker_runs', {
  id: integer('id').primaryKey({ autoIncrement: true }), job: text('job').notNull(), status: text('status').notNull().default('running'),
  startedAt: integer('started_at', { mode: 'timestamp_ms' }).notNull().default(sql`(unixepoch() * 1000)`),
  finishedAt: integer('finished_at', { mode: 'timestamp_ms' }), checkedCount: integer('checked_count').notNull().default(0),
  succeededCount: integer('succeeded_count').notNull().default(0), failedCount: integer('failed_count').notNull().default(0), errorClass: text('error_class'),
}, (t) => ({
  oneRunning: uniqueIndex('uq_worker_runs_one_running').on(t.job).where(sql`status = 'running'`),
  jobTime: index('ix_worker_runs_job_time').on(t.job, t.startedAt),
  jobCheck: check('ck_worker_runs_job', sql`${t.job} IN ('recovery','partitions','review_expiry')`),
  statusCheck: check('ck_worker_runs_status', sql`${t.status} IN ('running','succeeded','failed')`),
}));

export const admins = table('admins', {
  id: integer('id').primaryKey({ autoIncrement: true }), publicId: text('public_id').notNull().unique(),
  username: text('username').notNull().unique(), displayName: text('display_name').notNull(), role: text('role').notNull(), status: text('status').notNull().default('active'),
  telegramId: integer('telegram_id').unique(), createdByAdminId: integer('created_by_admin_id'),
  roleChangedAt: integer('role_changed_at', { mode: 'timestamp_ms' }), roleChangedByAdminId: integer('role_changed_by_admin_id'),
  statusChangedAt: integer('status_changed_at', { mode: 'timestamp_ms' }), statusChangedByAdminId: integer('status_changed_by_admin_id'),
  createdAt: integer('created_at', { mode: 'timestamp_ms' }).notNull().default(sql`(unixepoch() * 1000)`),
  updatedAt: integer('updated_at', { mode: 'timestamp_ms' }).notNull().default(sql`(unixepoch() * 1000)`),
}, (t) => ({
  activeRole: index('ix_admins_role_status').on(t.role, t.status),
  roleCheck: check('ck_admins_role', sql`${t.role} IN ('owner','admin','support','viewer')`),
  statusCheck: check('ck_admins_status', sql`${t.status} IN ('active','disabled')`),
}));

export const adminCredentials = table('admin_credentials', {
  adminId: integer('admin_id').primaryKey(), passwordHash: text('password_hash').notNull(),
  passwordChangedAt: integer('password_changed_at', { mode: 'timestamp_ms' }).notNull(),
  totpSecretEnc: blob('totp_secret_enc'), totpConfirmedAt: integer('totp_confirmed_at', { mode: 'timestamp_ms' }),
  totpLastStep: integer('totp_last_step'), failedAttempts: integer('failed_attempts').notNull().default(0),
  lockedUntil: integer('locked_until', { mode: 'timestamp_ms' }),
  updatedAt: integer('updated_at', { mode: 'timestamp_ms' }).notNull().default(sql`(unixepoch() * 1000)`),
}, (t) => ({
  passwordHashCheck: check('ck_admin_credentials_password_hash', sql`${t.passwordHash} LIKE '$argon2id$%' AND length(${t.passwordHash}) <= 255`),
  totpEnvelopeLength: check('ck_admin_credentials_totp_envelope', sql`${t.totpSecretEnc} IS NULL OR length(${t.totpSecretEnc}) = 51`),
  totpConfirmed: check('ck_admin_credentials_totp_confirmed', sql`${t.totpConfirmedAt} IS NULL OR ${t.totpSecretEnc} IS NOT NULL`),
  failedAttempts: check('ck_admin_credentials_failed_attempts', sql`${t.failedAttempts} BETWEEN 0 AND 1000`),
}));

export const adminSessions = table('admin_sessions', {
  id: integer('id').primaryKey({ autoIncrement: true }), adminId: integer('admin_id').notNull(),
  tokenHash: blob('token_hash').notNull().unique(), stage: text('stage').notNull(),
  mfaAt: integer('mfa_at', { mode: 'timestamp_ms' }), createdAt: integer('created_at', { mode: 'timestamp_ms' }).notNull(),
  lastSeenAt: integer('last_seen_at', { mode: 'timestamp_ms' }).notNull(), expiresAt: integer('expires_at', { mode: 'timestamp_ms' }).notNull(),
  revokedAt: integer('revoked_at', { mode: 'timestamp_ms' }), revokeReason: text('revoke_reason'),
}, (t) => ({
  adminExpiry: index('ix_admin_sessions_admin_expiry').on(t.adminId, t.expiresAt),
  stageCheck: check('ck_admin_sessions_stage', sql`${t.stage} IN ('password','mfa')`),
  mfaCheck: check('ck_admin_sessions_mfa', sql`(${t.stage} = 'mfa') = (${t.mfaAt} IS NOT NULL)`),
  tokenHashLength: check('ck_admin_sessions_token_hash_length', sql`length(${t.tokenHash}) = 32`),
}));

export const reviewResolutions = table('review_resolutions', {
  id: integer('id').primaryKey({ autoIncrement: true }), publicId: text('public_id').notNull().unique(),
  requestId: integer('request_id').notNull(), outcome: text('outcome').notNull(), targetStatus: text('target_status').notNull(),
  closeReason: text('close_reason').notNull(), noteEnc: blob('note_enc').notNull(), state: text('state').notNull().default('pending'),
  proposedByAdminId: integer('proposed_by_admin_id').notNull(), proposedSource: text('proposed_source').notNull(),
  proposedAt: integer('proposed_at', { mode: 'timestamp_ms' }).notNull(), expiresAt: integer('expires_at', { mode: 'timestamp_ms' }).notNull(),
  decidedByAdminId: integer('decided_by_admin_id'), decidedSource: text('decided_source'), decidedSessionId: integer('decided_session_id'),
  decidedAt: integer('decided_at', { mode: 'timestamp_ms' }), decidedTx: text('decided_tx'),
}, (t) => ({
  requestState: index('ix_resolutions_request_state').on(t.requestId, t.state),
  pendingExpiry: index('ix_resolutions_expiry').on(t.expiresAt).where(sql`state = 'pending'`),
  stateCheck: check('ck_review_resolutions_state', sql`${t.state} IN ('pending','approved','rejected','withdrawn','expired')`),
  outcomeCheck: check('ck_review_resolutions_outcome', sql`${t.outcome} IN ('activation_confirmed','not_registered_confirmed','not_activated_confirmed')`),
  twoAdminCheck: check('ck_review_resolutions_two_admins', sql`${t.decidedByAdminId} IS NULL OR ${t.decidedByAdminId} <> ${t.proposedByAdminId}`),
  stateTimeCheck: check('ck_review_resolutions_state_time', sql`(${t.state} = 'pending') = (${t.decidedAt} IS NULL)`),
  transactionMarkerCheck: check('ck_review_resolutions_tx_marker', sql`(${t.decidedAt} IS NULL) = (${t.decidedTx} IS NULL)`),
  proposalExpiry: check('ck_review_resolutions_expiry', sql`${t.expiresAt} = ${t.proposedAt} + 604800000`),
  proposalSource: check('ck_review_resolutions_source', sql`${t.proposedSource} IN ('web','admin_bot')`),
  outcomeTarget: check('ck_review_resolutions_target', sql`(${t.outcome} = 'activation_confirmed' AND ${t.targetStatus} = 'verified' AND ${t.closeReason} = 'review_confirmed_activation') OR (${t.outcome} = 'not_registered_confirmed' AND ${t.targetStatus} = 'failed' AND ${t.closeReason} = 'review_confirmed_not_registered') OR (${t.outcome} = 'not_activated_confirmed' AND ${t.targetStatus} = 'expired' AND ${t.closeReason} = 'review_confirmed_not_activated')`),
}));

export const reviewEvidence = table('review_evidence', {
  id: integer('id').primaryKey({ autoIncrement: true }), resolutionId: integer('resolution_id').notNull(),
  evidenceType: text('evidence_type').notNull(), referenceEnc: blob('reference_enc').notNull(), addedByAdminId: integer('added_by_admin_id').notNull(),
  addedAt: integer('added_at', { mode: 'timestamp_ms' }).notNull().default(sql`(unixepoch() * 1000)`),
}, (t) => ({
  resolution: index('ix_evidence_resolution').on(t.resolutionId),
  typeCheck: check('ck_review_evidence_type', sql`${t.evidenceType} IN ('karvar_panel_record','karvar_official_letter','karvar_support_ticket')`),
  referenceEnvelopeLength: check('ck_review_evidence_reference_length', sql`length(${t.referenceEnc}) = 97`),
}));

export const auditEvents = table('audit_events', {
  id: integer('id').primaryKey({ autoIncrement: true }), occurredAt: integer('occurred_at', { mode: 'timestamp_ms' }).notNull().default(sql`(unixepoch() * 1000)`),
  txId: text('tx_id'), eventType: text('event_type').notNull(), severity: text('severity').notNull(), actorType: text('actor_type').notNull(),
  actorUserId: integer('actor_user_id'), actorAdminId: integer('actor_admin_id'), subjectUserId: integer('subject_user_id'),
  subjectAdminId: integer('subject_admin_id'), requestId: integer('request_id'), subscriptionId: integer('subscription_id'),
  outcome: text('outcome'), httpStatus: integer('http_status'), codeExtraction: text('code_extraction').notNull().default('not_attempted'),
  correlationId: text('correlation_id').notNull(), source: text('source').notNull(), metadata: json('metadata').notNull().default({}),
}, (t) => ({
  subject: index('ix_audit_subject').on(t.subjectUserId, t.occurredAt),
  request: index('ix_audit_request').on(t.requestId, t.occurredAt),
  type: index('ix_audit_type').on(t.eventType, t.occurredAt),
  correlation: index('ix_audit_correlation').on(t.correlationId),
  actor: index('ix_audit_actor_user').on(t.actorUserId, t.eventType, t.occurredAt),
  severityCheck: check('ck_audit_events_severity', sql`${t.severity} IN ('info','warning','error','critical')`),
  actorCheck: check('ck_audit_events_actor_type', sql`${t.actorType} IN ('user','admin','system')`),
  sourceCheck: check('ck_audit_events_source', sql`${t.source} IN ('bot','worker','migration','web','admin_bot','cli')`),
  outcomeCheck: check('ck_audit_events_outcome', sql`${t.outcome} IS NULL OR ${t.outcome} IN ('success','failure','denied')`),
  httpStatusCheck: check('ck_audit_events_http_status', sql`${t.httpStatus} IS NULL OR ${t.httpStatus} BETWEEN 100 AND 599`),
  actorUserCheck: check('ck_audit_events_actor_user', sql`${t.actorType} <> 'user' OR (${t.actorUserId} IS NOT NULL AND ${t.actorAdminId} IS NULL)`),
  actorAdminCheck: check('ck_audit_events_actor_admin', sql`${t.actorType} <> 'admin' OR ${t.actorAdminId} IS NOT NULL`),
  adminSourceCheck: check('ck_audit_events_admin_source', sql`${t.actorType} <> 'admin' OR ${t.source} IN ('web','admin_bot','cli')`),
  actorSystemCheck: check('ck_audit_events_actor_system', sql`${t.actorType} <> 'system' OR (${t.actorUserId} IS NULL AND ${t.actorAdminId} IS NULL)`),
}));

// Source config allow-list is migrated here as data; no permissive runtime default.
export const allowedUsers = table('allowed_users', {
  telegramId: integer('telegram_id').primaryKey(), status: text('status').notNull().default('active'),
  createdAt: integer('created_at', { mode: 'timestamp_ms' }).notNull().default(sql`(unixepoch() * 1000)`),
});
