"""admin foundation: admins, credentials, sessions, two-admin review resolutions, audit sources

Revision ID: 0010
Revises: 0009

* ``admins`` (owner/admin/support/viewer) with DB-enforced management rules:
  no self role/status change, reactivation only by an owner, always >= 1 active
  owner, every change audited in the same transaction.
* ``admin_credentials`` (Argon2id PHC hash, encrypted TOTP secret, lockout) and
  ``admin_sessions`` (only a SHA-256 of the token is stored; stage password -> mfa).
* ``review_resolutions`` + ``review_evidence``: the only way out of a review state.
  A proposal (owner/admin/support) needs encrypted official evidence; the decision
  is made by a *different* owner/admin in an MFA web session; leaving the review
  state is only possible in the transaction that approved the proposal.
* Audit: sources ``web`` / ``admin_bot`` / ``cli``, ``subject_admin_id``, FKs to
  admins, new event types and metadata keys.

The acting admin is passed per transaction with
``set_config('hamoon.actor_admin_id', <id>, true)``; triggers re-check it
(defence in depth behind the service-level RBAC).

Function bodies from 0005/0006/0007 are reused verbatim and patched in exactly
one place each (asserted), so the downgrade restores the original text.
"""

import importlib.util
from collections.abc import Sequence
from pathlib import Path

from migrations._sql import run

revision: str = "0010"
down_revision: str | None = "0009"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

ROLES = ("owner", "admin", "support", "viewer")
ADMIN_STATUSES = ("active", "disabled")
PROPOSER_ROLES = ("owner", "admin", "support")
DECIDER_ROLES = ("owner", "admin")
# outcome -> (target status, close reason)
OUTCOMES = {
    "activation_confirmed": ("verified", "review_confirmed_activation"),
    "not_registered_confirmed": ("failed", "review_confirmed_not_registered"),
    "not_activated_confirmed": ("expired", "review_confirmed_not_activated"),
}
NEW_CLOSE_REASONS = tuple(cr for _, cr in OUTCOMES.values())
RESOLUTION_STATES = ("pending", "approved", "rejected", "withdrawn", "expired")
EVIDENCE_TYPES = ("karvar_panel_record", "karvar_official_letter", "karvar_support_ticket")
REVIEW = ("submission_unknown", "verification_unknown", "needs_review")
REVIEW_EXITS = (
    ("submission_unknown", "failed"),
    ("submission_unknown", "expired"),
    ("verification_unknown", "verified"),
    ("verification_unknown", "failed"),
    ("verification_unknown", "expired"),
    ("needs_review", "verified"),
    ("needs_review", "failed"),
    ("needs_review", "expired"),
)
SOURCES = ("bot", "worker", "migration", "web", "admin_bot", "cli")
PERMISSIONS = (
    "dashboard.view", "requests.view", "requests.view_sensitive", "review.view", "review.propose",
    "review.decide", "subscriptions.view", "audit.view", "admins.view", "admins.manage",
)
AUTH_FAILURES = ("bad_credentials", "bad_totp", "locked", "disabled", "mfa_not_enrolled")
REVOKE_REASONS = ("logout", "admin_revoked", "admin_disabled", "replaced")
SESSION_MAX = "12 hours"
PROPOSAL_TTL = "7 days"
# Envelope lengths (3 header + 12 nonce + plaintext + 16 tag); see hamoon.core.crypto.
ENV_TOTP = 3 + 12 + 20 + 16
ENV_REFERENCE = 3 + 12 + 66 + 16
ENV_NOTE = 3 + 12 + 402 + 16

NEW_EVENT_TYPES = [
    # code, category, severity, allowed keys, user_visible
    ("admin.created", "admin", "info", "role", False),
    ("admin.role_changed", "admin", "warning", "from_role,to_role", False),
    ("admin.status_changed", "admin", "warning", "from_admin_status,admin_status", False),
    ("admin.telegram_linked", "admin", "info", "", False),
    ("auth.login_succeeded", "auth", "info", "auth_channel", False),
    ("auth.login_failed", "auth", "warning", "auth_channel,auth_failure", False),
    ("auth.logout", "auth", "info", "auth_channel", False),
    ("auth.mfa_enrolled", "auth", "info", "", False),
    ("auth.password_changed", "auth", "warning", "", False),
    ("review.resolution_proposed", "review", "info", "resolution_id,resolution_outcome", False),
    ("review.evidence_added", "review", "info", "resolution_id,evidence_type", False),
    ("review.resolution_approved", "review", "warning", "resolution_id,resolution_outcome", False),
    ("review.resolution_rejected", "review", "info", "resolution_id", False),
    ("review.resolution_withdrawn", "review", "info", "resolution_id", False),
    ("review.resolution_expired", "review", "info", "resolution_id", False),
    ("review.sensitive_viewed", "review", "warning", "sensitive_field", False),
    ("security.rbac_denied", "security", "warning", "permission", False),
]
STATE_EVENTS = {
    "approved": "review.resolution_approved",
    "rejected": "review.resolution_rejected",
    "withdrawn": "review.resolution_withdrawn",
    "expired": "review.resolution_expired",
}


def q(values) -> str:
    return "(" + ",".join(f"'{v}'" for v in values) + ")"


def arr(values) -> str:
    return "ARRAY[" + ",".join(f"'{v}'" for v in values) + "]::text[]"


NEW_METADATA_KEYS = [
    # key, value_type, enum_values, int_min, int_max
    ("role", "enum", arr(ROLES), None, None),
    ("from_role", "enum", arr(ROLES), None, None),
    ("to_role", "enum", arr(ROLES), None, None),
    ("admin_status", "enum", arr(ADMIN_STATUSES), None, None),
    ("from_admin_status", "enum", arr(ADMIN_STATUSES), None, None),
    ("auth_channel", "enum", arr(("web", "admin_bot")), None, None),
    ("auth_failure", "enum", arr(AUTH_FAILURES), None, None),
    ("resolution_id", "int", "NULL", 1, 10000000),
    ("resolution_outcome", "enum", arr(OUTCOMES), None, None),
    ("evidence_type", "enum", arr(EVIDENCE_TYPES), None, None),
    ("sensitive_field", "enum", arr(("keyno", "evidence_reference", "resolution_note")), None, None),
    ("permission", "enum", arr(PERMISSIONS), None, None),
]


# --- reuse of earlier function bodies ------------------------------------------------


def _statements(rev: str) -> list[str]:
    path = next(Path(__file__).parent.glob(f"{rev}_*.py"))
    spec = importlib.util.spec_from_file_location(f"_hamoon_migration_{rev}", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    captured: list[str] = []
    module.run = lambda stmts: captured.extend(s.strip() for s in stmts)
    module.upgrade()
    return captured


def _function(rev: str, name: str) -> str:
    found = [s for s in _statements(rev) if s.startswith(f"CREATE FUNCTION hamoon.{name}(")]
    assert len(found) == 1, (rev, name)
    return found[0].replace("CREATE FUNCTION", "CREATE OR REPLACE FUNCTION", 1)


def _patch(sql: str, old: str, new: str) -> str:
    assert sql.count(old) == 1, old
    return sql.replace(old, new)


def _patched_functions() -> tuple[list[str], list[str]]:
    """(upgrade versions, original versions) of the three functions 0010 changes."""
    m5 = importlib.util.spec_from_file_location("_m5", next(Path(__file__).parent.glob("0005_*.py")))
    mod5 = importlib.util.module_from_spec(m5)
    m5.loader.exec_module(mod5)
    guard = _function("0005", "registration_requests_guard")
    exits = ",".join(f"('{a}','{b}')" for a, b in REVIEW_EXITS)
    new_guard = _patch(guard, mod5.TRANSITION_PAIRS, mod5.TRANSITION_PAIRS + "," + exits)

    pair = _function("0007", "check_review_pair")
    new_pair = _patch(
        pair,
        "IF COALESCE(v_in_review, false) <> (v_case.request_id IS NOT NULL) THEN",
        "IF (COALESCE(v_in_review, false) AND v_case.request_id IS NULL)\n"
        "                 OR (NOT COALESCE(v_in_review, false) AND v_case.request_id IS NOT NULL\n"
        "                     AND NOT EXISTS (SELECT 1 FROM hamoon.review_resolutions rr\n"
        "                                      WHERE rr.request_id = p_request_id AND rr.state = 'approved')) THEN",
    )
    return [new_guard, new_pair], [guard, pair]


# --- SQL -------------------------------------------------------------------------------

REJECT = "RAISE EXCEPTION USING ERRCODE = 'check_violation', MESSAGE ="


def _admin_sql() -> list[str]:
    return [
        """
        CREATE FUNCTION hamoon.current_actor_admin() RETURNS bigint
        LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
          SELECT NULLIF(pg_catalog.current_setting('hamoon.actor_admin_id', true), '')::bigint
        $$
        """,
        "REVOKE ALL ON FUNCTION hamoon.current_actor_admin() FROM PUBLIC",
        f"""
        CREATE TABLE hamoon.admins (
          id                          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
          public_id                   uuid NOT NULL DEFAULT gen_random_uuid() UNIQUE,
          username                    text NOT NULL UNIQUE CHECK (username ~ '^[a-z][a-z0-9_.-]{{2,31}}$'),
          display_name                text NOT NULL CHECK (char_length(display_name) BETWEEN 1 AND 100),
          role                        text NOT NULL CHECK (role IN {q(ROLES)}),
          status                      text NOT NULL DEFAULT 'active' CHECK (status IN {q(ADMIN_STATUSES)}),
          telegram_id                 bigint UNIQUE CHECK (telegram_id > 0),
          created_by_admin_id         bigint REFERENCES hamoon.admins (id),
          role_changed_at             timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp(),
          role_changed_by_admin_id    bigint REFERENCES hamoon.admins (id),
          status_changed_at           timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp(),
          status_changed_by_admin_id  bigint REFERENCES hamoon.admins (id),
          created_at                  timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp(),
          updated_at                  timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp()
        )
        """,
        "CREATE INDEX ix_admins_role_status ON hamoon.admins (role, status)",
        f"""
        CREATE FUNCTION hamoon.admins_guard() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
        DECLARE
          v_actor bigint := hamoon.current_actor_admin();
          a record;
          v_now timestamptz := pg_catalog.clock_timestamp();
        BEGIN
          IF TG_OP = 'INSERT' THEN
            IF NEW.status <> 'active' THEN
              {REJECT} 'admins are created active';
            END IF;
            IF v_actor IS NULL THEN
              -- bootstrap (CLI): only the very first admin, and it must be an owner
              IF EXISTS (SELECT 1 FROM hamoon.admins) OR NEW.role <> 'owner' THEN
                {REJECT} 'only the first owner can be created without an acting admin';
              END IF;
            ELSE
              SELECT role, status INTO a FROM hamoon.admins WHERE id = v_actor;
              IF NOT FOUND OR a.status <> 'active' THEN
                {REJECT} 'acting admin is not active';
              END IF;
              IF NOT (a.role = 'owner' OR (a.role = 'admin' AND NEW.role IN ('support','viewer'))) THEN
                {REJECT} 'not allowed to create an admin with this role';
              END IF;
            END IF;
            NEW.created_by_admin_id := v_actor;
            NEW.role_changed_by_admin_id := v_actor;
            NEW.status_changed_by_admin_id := v_actor;
            NEW.created_at := v_now;
            NEW.role_changed_at := v_now;
            NEW.status_changed_at := v_now;
            RETURN NEW;
          END IF;

          IF (NEW.id, NEW.public_id, NEW.username, NEW.created_by_admin_id, NEW.created_at)
             IS DISTINCT FROM (OLD.id, OLD.public_id, OLD.username, OLD.created_by_admin_id, OLD.created_at) THEN
            {REJECT} 'immutable admin columns changed';
          END IF;
          IF (NEW.role, NEW.status, NEW.telegram_id, NEW.display_name)
             IS NOT DISTINCT FROM (OLD.role, OLD.status, OLD.telegram_id, OLD.display_name) THEN
            NEW.role_changed_at := OLD.role_changed_at;
            NEW.role_changed_by_admin_id := OLD.role_changed_by_admin_id;
            NEW.status_changed_at := OLD.status_changed_at;
            NEW.status_changed_by_admin_id := OLD.status_changed_by_admin_id;
            RETURN NEW;
          END IF;
          IF v_actor IS NULL THEN
            {REJECT} 'admin changes need an acting admin';
          END IF;
          SELECT role, status INTO a FROM hamoon.admins WHERE id = v_actor;
          IF NOT FOUND OR a.status <> 'active' THEN
            {REJECT} 'acting admin is not active';
          END IF;
          IF v_actor = NEW.id THEN
            IF NEW.role IS DISTINCT FROM OLD.role OR NEW.status IS DISTINCT FROM OLD.status THEN
              {REJECT} 'admins cannot change their own role or status';
            END IF;
            IF NEW.telegram_id IS DISTINCT FROM OLD.telegram_id AND a.role <> 'owner' THEN
              {REJECT} 'only an owner can link their own Telegram account';
            END IF;
          ELSIF a.role <> 'owner' AND NOT (a.role = 'admin' AND OLD.role IN ('support','viewer')
                                           AND NEW.role IN ('support','viewer')) THEN
            {REJECT} 'not allowed to manage this admin';
          END IF;
          IF OLD.status = 'disabled' AND NEW.status = 'active' AND a.role <> 'owner' THEN
            {REJECT} 'only an owner can reactivate an admin';
          END IF;
          IF NEW.role IS DISTINCT FROM OLD.role THEN
            NEW.role_changed_at := v_now;
            NEW.role_changed_by_admin_id := v_actor;
          ELSE
            NEW.role_changed_at := OLD.role_changed_at;
            NEW.role_changed_by_admin_id := OLD.role_changed_by_admin_id;
          END IF;
          IF NEW.status IS DISTINCT FROM OLD.status THEN
            NEW.status_changed_at := v_now;
            NEW.status_changed_by_admin_id := v_actor;
          ELSE
            NEW.status_changed_at := OLD.status_changed_at;
            NEW.status_changed_by_admin_id := OLD.status_changed_by_admin_id;
          END IF;
          RETURN NEW;
        END $$
        """,
        "REVOKE ALL ON FUNCTION hamoon.admins_guard() FROM PUBLIC",
        """CREATE TRIGGER a10_admins_guard BEFORE INSERT OR UPDATE ON hamoon.admins
           FOR EACH ROW EXECUTE FUNCTION hamoon.admins_guard()""",
        """CREATE TRIGGER a90_admins_touch BEFORE UPDATE ON hamoon.admins
           FOR EACH ROW EXECUTE FUNCTION hamoon.touch_updated_at()""",
        """CREATE TRIGGER a00_admins_no_delete BEFORE DELETE ON hamoon.admins
           FOR EACH ROW EXECUTE FUNCTION hamoon.forbid_modification()""",
        """CREATE TRIGGER a00_admins_no_truncate BEFORE TRUNCATE ON hamoon.admins
           FOR EACH STATEMENT EXECUTE FUNCTION hamoon.forbid_modification()""",
        # at commit: >= 1 active owner, and every creation / role / status change is audited
        """
        CREATE FUNCTION hamoon.admins_commit_check() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
        DECLARE
          v_tx xid8 := pg_catalog.pg_current_xact_id();
        BEGIN
          IF NOT EXISTS (SELECT 1 FROM hamoon.admins WHERE role = 'owner' AND status = 'active') THEN
            RAISE EXCEPTION USING ERRCODE = 'integrity_constraint_violation',
              MESSAGE = 'at least one active owner is required';
          END IF;
          IF TG_OP = 'INSERT' THEN
            IF NOT EXISTS (SELECT 1 FROM hamoon.audit_events e WHERE e.tx_id = v_tx
                             AND e.event_type = 'admin.created' AND e.subject_admin_id = NEW.id) THEN
              RAISE EXCEPTION USING ERRCODE = 'integrity_constraint_violation',
                MESSAGE = 'admin created without audit event';
            END IF;
            RETURN NULL;
          END IF;
          IF NEW.role IS DISTINCT FROM OLD.role AND NOT EXISTS (
               SELECT 1 FROM hamoon.audit_events e WHERE e.tx_id = v_tx AND e.event_type = 'admin.role_changed'
                  AND e.subject_admin_id = NEW.id AND e.metadata ->> 'to_role' = NEW.role) THEN
            RAISE EXCEPTION USING ERRCODE = 'integrity_constraint_violation',
              MESSAGE = 'admin role changed without audit event';
          END IF;
          IF NEW.status IS DISTINCT FROM OLD.status AND NOT EXISTS (
               SELECT 1 FROM hamoon.audit_events e WHERE e.tx_id = v_tx AND e.event_type = 'admin.status_changed'
                  AND e.subject_admin_id = NEW.id AND e.metadata ->> 'admin_status' = NEW.status) THEN
            RAISE EXCEPTION USING ERRCODE = 'integrity_constraint_violation',
              MESSAGE = 'admin status changed without audit event';
          END IF;
          RETURN NULL;
        END $$
        """,
        "REVOKE ALL ON FUNCTION hamoon.admins_commit_check() FROM PUBLIC",
        """CREATE CONSTRAINT TRIGGER z90_admins_commit_check AFTER INSERT OR UPDATE ON hamoon.admins
           DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION hamoon.admins_commit_check()""",
        # an active admin with one of the roles, who is not the user behind the request
        f"""
        CREATE FUNCTION hamoon.assert_admin_can(p_admin bigint, p_roles text[], p_request bigint)
        RETURNS void LANGUAGE plpgsql STABLE SET search_path = pg_catalog, pg_temp AS $$
        DECLARE
          a record;
        BEGIN
          SELECT role, status, telegram_id INTO a FROM hamoon.admins WHERE id = p_admin;
          IF NOT FOUND OR a.status <> 'active' THEN
            {REJECT} 'acting admin is not active';
          END IF;
          IF NOT (a.role = ANY (p_roles)) THEN
            {REJECT} 'acting admin role is not allowed';
          END IF;
          IF p_request IS NOT NULL AND a.telegram_id IS NOT NULL AND EXISTS (
               SELECT 1 FROM hamoon.registration_requests r JOIN hamoon.users u ON u.id = r.user_id
                WHERE r.id = p_request AND u.telegram_id = a.telegram_id) THEN
            {REJECT} 'admins cannot act on their own requests';
          END IF;
        END $$
        """,
        "REVOKE ALL ON FUNCTION hamoon.assert_admin_can(bigint, text[], bigint) FROM PUBLIC",
        # --- credentials ---
        f"""
        CREATE TABLE hamoon.admin_credentials (
          admin_id            bigint PRIMARY KEY REFERENCES hamoon.admins (id),
          password_hash       text NOT NULL CHECK (password_hash LIKE '$argon2id$%' AND char_length(password_hash) <= 255),
          password_changed_at timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp(),
          totp_secret_enc     bytea CHECK (totp_secret_enc IS NULL OR (octet_length(totp_secret_enc) = {ENV_TOTP}
                                AND get_byte(totp_secret_enc, 0) = 1)),
          totp_confirmed_at   timestamptz,
          totp_last_step      bigint CHECK (totp_last_step >= 0),
          failed_attempts     smallint NOT NULL DEFAULT 0 CHECK (failed_attempts BETWEEN 0 AND 1000),
          locked_until        timestamptz,
          updated_at          timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp(),
          CONSTRAINT ck_ac_totp_confirmed CHECK (totp_confirmed_at IS NULL OR totp_secret_enc IS NOT NULL)
        )
        """,
        """CREATE TRIGGER a90_admin_credentials_touch BEFORE UPDATE ON hamoon.admin_credentials
           FOR EACH ROW EXECUTE FUNCTION hamoon.touch_updated_at()""",
        """CREATE TRIGGER a00_admin_credentials_no_delete BEFORE DELETE ON hamoon.admin_credentials
           FOR EACH ROW EXECUTE FUNCTION hamoon.forbid_modification()""",
        """CREATE TRIGGER a00_admin_credentials_no_truncate BEFORE TRUNCATE ON hamoon.admin_credentials
           FOR EACH STATEMENT EXECUTE FUNCTION hamoon.forbid_modification()""",
        # --- sessions ---
        f"""
        CREATE TABLE hamoon.admin_sessions (
          id            bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
          admin_id      bigint NOT NULL REFERENCES hamoon.admins (id),
          token_hash    bytea NOT NULL UNIQUE CHECK (octet_length(token_hash) = 32),
          stage         text NOT NULL DEFAULT 'password' CHECK (stage IN ('password','mfa')),
          mfa_at        timestamptz,
          created_at    timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp(),
          last_seen_at  timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp(),
          expires_at    timestamptz NOT NULL,
          revoked_at    timestamptz,
          revoke_reason text CHECK (revoke_reason IN {q(REVOKE_REASONS)}),
          CONSTRAINT ck_as_mfa CHECK ((stage = 'mfa') = (mfa_at IS NOT NULL)),
          CONSTRAINT ck_as_expiry CHECK (expires_at > created_at AND expires_at <= created_at + interval '{SESSION_MAX}'),
          CONSTRAINT ck_as_revoked CHECK ((revoked_at IS NULL) = (revoke_reason IS NULL))
        )
        """,
        "CREATE INDEX ix_admin_sessions_admin ON hamoon.admin_sessions (admin_id) WHERE revoked_at IS NULL",
        f"""
        CREATE FUNCTION hamoon.admin_sessions_guard() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
        BEGIN
          IF TG_OP = 'INSERT' THEN
            IF NEW.stage <> 'password' OR NEW.revoked_at IS NOT NULL THEN
              {REJECT} 'sessions start at the password stage';
            END IF;
            IF NOT EXISTS (SELECT 1 FROM hamoon.admins WHERE id = NEW.admin_id AND status = 'active') THEN
              {REJECT} 'admin is not active';
            END IF;
            NEW.created_at := pg_catalog.clock_timestamp();
            RETURN NEW;
          END IF;
          IF (NEW.id, NEW.admin_id, NEW.token_hash, NEW.created_at, NEW.expires_at)
             IS DISTINCT FROM (OLD.id, OLD.admin_id, OLD.token_hash, OLD.created_at, OLD.expires_at) THEN
            {REJECT} 'immutable session columns changed';
          END IF;
          IF OLD.revoked_at IS NOT NULL THEN
            {REJECT} 'revoked sessions are immutable';
          END IF;
          IF OLD.stage = 'mfa' AND NEW.stage <> 'mfa' THEN
            {REJECT} 'session stage cannot go back';
          END IF;
          RETURN NEW;
        END $$
        """,
        "REVOKE ALL ON FUNCTION hamoon.admin_sessions_guard() FROM PUBLIC",
        """CREATE TRIGGER a10_admin_sessions_guard BEFORE INSERT OR UPDATE ON hamoon.admin_sessions
           FOR EACH ROW EXECUTE FUNCTION hamoon.admin_sessions_guard()""",
        """CREATE TRIGGER a00_admin_sessions_no_delete BEFORE DELETE ON hamoon.admin_sessions
           FOR EACH ROW EXECUTE FUNCTION hamoon.forbid_modification()""",
        """CREATE TRIGGER a00_admin_sessions_no_truncate BEFORE TRUNCATE ON hamoon.admin_sessions
           FOR EACH STATEMENT EXECUTE FUNCTION hamoon.forbid_modification()""",
    ]


def _audit_sql() -> list[str]:
    stmts = [
        "ALTER TABLE hamoon.audit_events ADD COLUMN subject_admin_id bigint",
        "ALTER TABLE hamoon.audit_events DROP CONSTRAINT audit_events_source_check",
        f"ALTER TABLE hamoon.audit_events ADD CONSTRAINT ck_audit_events_source CHECK (source IN {q(SOURCES)})",
        """ALTER TABLE hamoon.audit_events ADD CONSTRAINT ck_audit_events_admin_source
           CHECK (actor_type <> 'admin' OR source IN ('web','admin_bot','cli'))""",
        """ALTER TABLE hamoon.audit_events ADD CONSTRAINT fk_audit_events_actor_admin
           FOREIGN KEY (actor_admin_id) REFERENCES hamoon.admins (id)""",
        """ALTER TABLE hamoon.audit_events ADD CONSTRAINT fk_audit_events_subject_admin
           FOREIGN KEY (subject_admin_id) REFERENCES hamoon.admins (id)""",
        "CREATE INDEX ix_audit_events_subject_admin ON hamoon.audit_events (subject_admin_id, occurred_at)",
        "GRANT INSERT (subject_admin_id) ON hamoon.audit_events TO hamoon_runtime",
        "ALTER TABLE hamoon.audit_event_types DROP CONSTRAINT audit_event_types_category_check",
        """ALTER TABLE hamoon.audit_event_types ADD CONSTRAINT ck_audit_event_types_category CHECK (category IN
           ('user','registration','consent','karvar','review','security','system','admin','auth'))""",
        # catalog enums that grow with this migration
        f"""UPDATE hamoon.audit_metadata_keys
              SET enum_values = enum_values || {arr(NEW_CLOSE_REASONS)} WHERE key = 'close_reason'""",
        "UPDATE hamoon.audit_metadata_keys SET enum_values = enum_values || ARRAY['review_expiry'] WHERE key = 'job'",
        "ALTER TABLE hamoon.worker_runs DROP CONSTRAINT worker_runs_job_check",
        """ALTER TABLE hamoon.worker_runs ADD CONSTRAINT ck_worker_runs_job
           CHECK (job IN ('recovery','partitions','review_expiry'))""",
    ]
    for key, vtype, enums, imin, imax in NEW_METADATA_KEYS:
        lo = "NULL" if imin is None else str(imin)
        hi = "NULL" if imax is None else str(imax)
        stmts.append(
            "INSERT INTO hamoon.audit_metadata_keys (key, value_type, enum_values, int_min, int_max, max_items) "
            f"VALUES ('{key}', '{vtype}', {enums}, {lo}, {hi}, NULL)"
        )
    for code, cat, sev, keys, visible in NEW_EVENT_TYPES:
        allowed = arr(keys.split(",")) if keys else "'{}'::text[]"
        stmts.append(
            "INSERT INTO hamoon.audit_event_types (code, category, default_severity, allowed_metadata_keys, user_visible) "
            f"VALUES ('{code}', '{cat}', '{sev}', {allowed}, {str(visible).lower()})"
        )
    return stmts


def _review_sql() -> list[str]:
    target = " ".join(f"WHEN '{o}' THEN '{t}'" for o, (t, _) in OUTCOMES.items())
    close = " ".join(f"WHEN '{o}' THEN '{c}'" for o, (_, c) in OUTCOMES.items())
    state_event = " ".join(f"WHEN '{s}' THEN '{e}'" for s, e in STATE_EVENTS.items())
    return [
        f"""
        CREATE TABLE hamoon.review_resolutions (
          id                   bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
          public_id            uuid NOT NULL DEFAULT gen_random_uuid() UNIQUE,
          request_id           bigint NOT NULL REFERENCES hamoon.review_cases (request_id),
          outcome              text NOT NULL CHECK (outcome IN {q(OUTCOMES)}),
          target_status        text GENERATED ALWAYS AS (CASE outcome {target} END) STORED,
          close_reason         text GENERATED ALWAYS AS (CASE outcome {close} END) STORED,
          note_enc             bytea NOT NULL CHECK (octet_length(note_enc) = {ENV_NOTE} AND get_byte(note_enc, 0) = 1),
          state                text NOT NULL DEFAULT 'pending' CHECK (state IN {q(RESOLUTION_STATES)}),
          proposed_by_admin_id bigint NOT NULL REFERENCES hamoon.admins (id),
          proposed_source      text NOT NULL CHECK (proposed_source IN ('web','admin_bot')),
          proposed_at          timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp(),
          expires_at           timestamptz NOT NULL,
          decided_by_admin_id  bigint REFERENCES hamoon.admins (id),
          decided_source       text CHECK (decided_source = 'web'),
          decided_session_id   bigint REFERENCES hamoon.admin_sessions (id),
          decided_at           timestamptz,
          decided_tx           xid8,
          CONSTRAINT ck_rr_expiry CHECK (expires_at = proposed_at + interval '{PROPOSAL_TTL}'),
          CONSTRAINT ck_rr_two_admins CHECK (decided_by_admin_id IS NULL OR decided_by_admin_id <> proposed_by_admin_id),
          CONSTRAINT ck_rr_open CHECK ((state = 'pending') = (decided_at IS NULL)),
          CONSTRAINT ck_rr_tx CHECK ((decided_at IS NULL) = (decided_tx IS NULL)),
          CONSTRAINT ck_rr_decider CHECK ((state IN ('approved','rejected'))
            = (decided_by_admin_id IS NOT NULL AND decided_source IS NOT NULL AND decided_session_id IS NOT NULL))
        )
        """,
        "CREATE UNIQUE INDEX uq_rr_one_pending ON hamoon.review_resolutions (request_id) WHERE state = 'pending'",
        "CREATE UNIQUE INDEX uq_rr_one_approved ON hamoon.review_resolutions (request_id) WHERE state = 'approved'",
        "CREATE INDEX ix_rr_pending_expiry ON hamoon.review_resolutions (expires_at) WHERE state = 'pending'",
        f"""
        CREATE TABLE hamoon.review_evidence (
          id                bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
          resolution_id     bigint NOT NULL REFERENCES hamoon.review_resolutions (id),
          evidence_type     text NOT NULL CHECK (evidence_type IN {q(EVIDENCE_TYPES)}),
          reference_enc     bytea NOT NULL CHECK (octet_length(reference_enc) = {ENV_REFERENCE}
                              AND get_byte(reference_enc, 0) = 1),
          added_by_admin_id bigint NOT NULL REFERENCES hamoon.admins (id),
          added_at          timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp()
        )
        """,
        "CREATE INDEX ix_review_evidence_resolution ON hamoon.review_evidence (resolution_id)",
        f"""
        CREATE FUNCTION hamoon.review_resolutions_guard() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
        DECLARE
          v_actor bigint := hamoon.current_actor_admin();
          v_now timestamptz := pg_catalog.clock_timestamp();
          r record;
        BEGIN
          IF TG_OP = 'INSERT' THEN
            IF NEW.state <> 'pending' OR NEW.decided_by_admin_id IS NOT NULL THEN
              {REJECT} 'resolutions start as pending proposals';
            END IF;
            -- lock order: request -> case -> resolution
            SELECT status, verify_call_count INTO r FROM hamoon.registration_requests
             WHERE id = NEW.request_id FOR UPDATE;
            IF NOT FOUND OR r.status NOT IN {q(REVIEW)} THEN
              {REJECT} 'request is not in a review state';
            END IF;
            IF NEW.outcome = 'activation_confirmed'
               AND (r.status = 'submission_unknown' OR r.verify_call_count < 1) THEN
              {REJECT} 'activation can only be confirmed after this user submitted an OTP';
            END IF;
            IF v_actor IS NULL OR v_actor <> NEW.proposed_by_admin_id THEN
              {REJECT} 'the proposer must be the acting admin';
            END IF;
            PERFORM hamoon.assert_admin_can(v_actor, {arr(PROPOSER_ROLES)}, NEW.request_id);
            NEW.proposed_at := v_now;
            NEW.expires_at := v_now + interval '{PROPOSAL_TTL}';
            RETURN NEW;
          END IF;

          IF OLD.state <> 'pending' THEN
            {REJECT} 'resolution is already closed';
          END IF;
          IF (NEW.id, NEW.public_id, NEW.request_id, NEW.outcome, NEW.note_enc, NEW.proposed_by_admin_id,
              NEW.proposed_source, NEW.proposed_at, NEW.expires_at)
             IS DISTINCT FROM (OLD.id, OLD.public_id, OLD.request_id, OLD.outcome, OLD.note_enc,
              OLD.proposed_by_admin_id, OLD.proposed_source, OLD.proposed_at, OLD.expires_at) THEN
            {REJECT} 'immutable resolution columns changed';
          END IF;
          IF NEW.state = 'pending' THEN
            {REJECT} 'a resolution update must close the proposal';
          END IF;
          NEW.decided_at := v_now;
          NEW.decided_tx := pg_catalog.pg_current_xact_id();
          IF NEW.state IN ('approved','rejected') THEN
            IF v_actor IS NULL OR v_actor <> NEW.decided_by_admin_id THEN
              {REJECT} 'the decider must be the acting admin';
            END IF;
            IF v_actor = OLD.proposed_by_admin_id THEN
              {REJECT} 'the proposer cannot decide their own proposal';
            END IF;
            PERFORM hamoon.assert_admin_can(v_actor, {arr(DECIDER_ROLES)}, OLD.request_id);
            IF NOT EXISTS (SELECT 1 FROM hamoon.admin_sessions s
                            WHERE s.id = NEW.decided_session_id AND s.admin_id = v_actor AND s.stage = 'mfa'
                              AND s.revoked_at IS NULL AND s.expires_at > v_now) THEN
              {REJECT} 'decisions require an active MFA web session of the decider';
            END IF;
            IF v_now >= OLD.expires_at THEN
              {REJECT} 'proposal has expired';
            END IF;
            IF NEW.state = 'approved' AND NOT EXISTS (
                 SELECT 1 FROM hamoon.review_evidence ev WHERE ev.resolution_id = OLD.id) THEN
              {REJECT} 'approval requires official evidence';
            END IF;
          ELSIF NEW.state = 'withdrawn' THEN
            IF v_actor IS NULL OR v_actor <> OLD.proposed_by_admin_id OR NEW.decided_by_admin_id IS NOT NULL THEN
              {REJECT} 'only the proposer can withdraw a proposal';
            END IF;
            PERFORM hamoon.assert_admin_can(v_actor, {arr(PROPOSER_ROLES)}, NULL);
          ELSE -- expired: system (worker) only, after the deadline
            IF v_actor IS NOT NULL OR NEW.decided_by_admin_id IS NOT NULL OR v_now < OLD.expires_at THEN
              {REJECT} 'only the worker can expire an overdue proposal';
            END IF;
          END IF;
          RETURN NEW;
        END $$
        """,
        "REVOKE ALL ON FUNCTION hamoon.review_resolutions_guard() FROM PUBLIC",
        """CREATE TRIGGER a10_review_resolutions_guard BEFORE INSERT OR UPDATE ON hamoon.review_resolutions
           FOR EACH ROW EXECUTE FUNCTION hamoon.review_resolutions_guard()""",
        """CREATE TRIGGER a00_review_resolutions_no_delete BEFORE DELETE ON hamoon.review_resolutions
           FOR EACH ROW EXECUTE FUNCTION hamoon.forbid_modification()""",
        """CREATE TRIGGER a00_review_resolutions_no_truncate BEFORE TRUNCATE ON hamoon.review_resolutions
           FOR EACH STATEMENT EXECUTE FUNCTION hamoon.forbid_modification()""",
        f"""
        CREATE FUNCTION hamoon.review_resolutions_commit_check() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
        DECLARE
          v_tx xid8 := pg_catalog.pg_current_xact_id();
          v_event text;
        BEGIN
          IF TG_OP = 'INSERT' THEN
            v_event := 'review.resolution_proposed';
          ELSE
            v_event := (CASE NEW.state {state_event} END);
          END IF;
          IF NOT EXISTS (SELECT 1 FROM hamoon.audit_events e
                          WHERE e.tx_id = v_tx AND e.event_type = v_event AND e.request_id = NEW.request_id
                            AND (e.metadata ->> 'resolution_id')::bigint = NEW.id) THEN
            RAISE EXCEPTION USING ERRCODE = 'integrity_constraint_violation',
              MESSAGE = pg_catalog.format('resolution change without audit event %s', v_event);
          END IF;
          IF NEW.state = 'approved' AND NOT EXISTS (
               SELECT 1 FROM hamoon.registration_requests r
                WHERE r.id = NEW.request_id AND r.status = NEW.target_status AND r.close_reason = NEW.close_reason) THEN
            RAISE EXCEPTION USING ERRCODE = 'integrity_constraint_violation',
              MESSAGE = 'approved resolution must close the request in the same transaction';
          END IF;
          RETURN NULL;
        END $$
        """,
        "REVOKE ALL ON FUNCTION hamoon.review_resolutions_commit_check() FROM PUBLIC",
        """CREATE CONSTRAINT TRIGGER z90_review_resolutions_commit AFTER INSERT OR UPDATE ON hamoon.review_resolutions
           DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION hamoon.review_resolutions_commit_check()""",
        f"""
        CREATE FUNCTION hamoon.review_evidence_guard() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
        DECLARE
          v_actor bigint := hamoon.current_actor_admin();
          rr record;
        BEGIN
          SELECT state, proposed_by_admin_id, request_id INTO rr FROM hamoon.review_resolutions
           WHERE id = NEW.resolution_id FOR UPDATE;
          IF NOT FOUND OR rr.state <> 'pending' THEN
            {REJECT} 'evidence can only be added to a pending proposal';
          END IF;
          IF v_actor IS NULL OR v_actor <> NEW.added_by_admin_id OR v_actor <> rr.proposed_by_admin_id THEN
            {REJECT} 'only the proposer can add evidence';
          END IF;
          PERFORM hamoon.assert_admin_can(v_actor, {arr(PROPOSER_ROLES)}, rr.request_id);
          NEW.added_at := pg_catalog.clock_timestamp();
          RETURN NEW;
        END $$
        """,
        "REVOKE ALL ON FUNCTION hamoon.review_evidence_guard() FROM PUBLIC",
        """CREATE TRIGGER a10_review_evidence_guard BEFORE INSERT ON hamoon.review_evidence
           FOR EACH ROW EXECUTE FUNCTION hamoon.review_evidence_guard()""",
        """CREATE TRIGGER a00_review_evidence_immutable BEFORE UPDATE OR DELETE ON hamoon.review_evidence
           FOR EACH ROW EXECUTE FUNCTION hamoon.forbid_modification()""",
        """CREATE TRIGGER a00_review_evidence_no_truncate BEFORE TRUNCATE ON hamoon.review_evidence
           FOR EACH STATEMENT EXECUTE FUNCTION hamoon.forbid_modification()""",
        # leaving a review state: only with the proposal approved in this very transaction
        f"""
        CREATE FUNCTION hamoon.requests_review_exit() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
        DECLARE
          rr record;
        BEGIN
          IF OLD.status NOT IN {q(REVIEW)} OR NEW.status IS NOT DISTINCT FROM OLD.status THEN
            RETURN NEW;
          END IF;
          SELECT target_status, close_reason INTO rr FROM hamoon.review_resolutions
           WHERE request_id = NEW.id AND state = 'approved' AND decided_tx = pg_catalog.pg_current_xact_id();
          IF NOT FOUND THEN
            {REJECT} 'leaving review requires a two-admin approved resolution in this transaction';
          END IF;
          IF (NEW.status, NEW.close_reason) IS DISTINCT FROM (rr.target_status, rr.close_reason) THEN
            {REJECT} 'request status must match the approved resolution';
          END IF;
          IF NEW.status = 'verified' AND OLD.verify_call_count < 1 THEN
            {REJECT} 'activation can only be confirmed after this user submitted an OTP';
          END IF;
          IF NEW.status = 'expired' AND pg_catalog.clock_timestamp() < OLD.server_expires_at THEN
            {REJECT} 'the Karvar pending window has not elapsed yet';
          END IF;
          RETURN NEW;
        END $$
        """,
        "REVOKE ALL ON FUNCTION hamoon.requests_review_exit() FROM PUBLIC",
        """CREATE TRIGGER a15_requests_review_exit BEFORE UPDATE OF status ON hamoon.registration_requests
           FOR EACH ROW EXECUTE FUNCTION hamoon.requests_review_exit()""",
        # close reasons for review exits (widened; existing rows stay valid)
        "ALTER TABLE hamoon.registration_requests DROP CONSTRAINT ck_req_c11e",
        "ALTER TABLE hamoon.registration_requests DROP CONSTRAINT ck_req_c11f",
        "ALTER TABLE hamoon.registration_requests DROP CONSTRAINT ck_req_c11g",
        """ALTER TABLE hamoon.registration_requests ADD CONSTRAINT ck_req_c11e
           CHECK (status <> 'verified' OR close_reason IN ('verify_succeeded','review_confirmed_activation'))""",
        """ALTER TABLE hamoon.registration_requests ADD CONSTRAINT ck_req_c11f
           CHECK (status <> 'failed' OR close_reason IN ('not_sent','review_confirmed_not_registered'))""",
        """ALTER TABLE hamoon.registration_requests ADD CONSTRAINT ck_req_c11g
           CHECK (status <> 'expired' OR close_reason IN ('pending_window_elapsed','review_confirmed_not_activated'))""",
        # subscriptions created from an approved activation resolution
        "ALTER TABLE hamoon.subscriptions ADD COLUMN origin_resolution_id bigint UNIQUE REFERENCES hamoon.review_resolutions (id)",
        "ALTER TABLE hamoon.subscriptions DROP CONSTRAINT subscriptions_karvar_state_source_check",
        "ALTER TABLE hamoon.subscriptions DROP CONSTRAINT subscriptions_ownership_basis_check",
        """ALTER TABLE hamoon.subscriptions ADD CONSTRAINT ck_sub_state_source
           CHECK (karvar_state_source IN ('verify_otp_response','review_resolution'))""",
        """ALTER TABLE hamoon.subscriptions ADD CONSTRAINT ck_sub_ownership_basis
           CHECK (ownership_basis IN ('otp_verified_by_bot','otp_submitted_review_confirmed'))""",
        """ALTER TABLE hamoon.subscriptions ADD CONSTRAINT ck_sub_resolution_origin CHECK (
             (karvar_state_source = 'review_resolution') = (origin_resolution_id IS NOT NULL)
             AND (ownership_basis = 'otp_submitted_review_confirmed') = (origin_resolution_id IS NOT NULL))""",
        f"""
        CREATE FUNCTION hamoon.subscriptions_resolution_guard() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
        BEGIN
          IF TG_OP = 'UPDATE' THEN
            IF NEW.origin_resolution_id IS DISTINCT FROM OLD.origin_resolution_id THEN
              {REJECT} 'immutable subscription columns changed';
            END IF;
            RETURN NEW;
          END IF;
          IF NEW.origin_resolution_id IS NOT NULL AND NOT EXISTS (
               SELECT 1 FROM hamoon.review_resolutions rr
                WHERE rr.id = NEW.origin_resolution_id AND rr.request_id = NEW.origin_request_id
                  AND rr.state = 'approved' AND rr.outcome = 'activation_confirmed') THEN
            {REJECT} 'subscription must come from an approved activation resolution of its request';
          END IF;
          RETURN NEW;
        END $$
        """,
        "REVOKE ALL ON FUNCTION hamoon.subscriptions_resolution_guard() FROM PUBLIC",
        """CREATE TRIGGER a15_subscriptions_resolution BEFORE INSERT OR UPDATE ON hamoon.subscriptions
           FOR EACH ROW EXECUTE FUNCTION hamoon.subscriptions_resolution_guard()""",
    ]


GRANTS = [
    "GRANT EXECUTE ON FUNCTION hamoon.current_actor_admin() TO hamoon_runtime",
    "GRANT EXECUTE ON FUNCTION hamoon.assert_admin_can(bigint, text[], bigint) TO hamoon_runtime",
    """GRANT SELECT, INSERT ON hamoon.admins, hamoon.admin_credentials, hamoon.admin_sessions,
             hamoon.review_resolutions, hamoon.review_evidence TO hamoon_runtime""",
    "GRANT UPDATE (role, status, telegram_id, display_name) ON hamoon.admins TO hamoon_runtime",
    """GRANT UPDATE (password_hash, password_changed_at, totp_secret_enc, totp_confirmed_at, totp_last_step,
             failed_attempts, locked_until) ON hamoon.admin_credentials TO hamoon_runtime""",
    "GRANT UPDATE (stage, mfa_at, last_seen_at, revoked_at, revoke_reason) ON hamoon.admin_sessions TO hamoon_runtime",
    """GRANT UPDATE (state, decided_by_admin_id, decided_source, decided_session_id)
             ON hamoon.review_resolutions TO hamoon_runtime""",
]


def upgrade() -> None:
    new_functions, _ = _patched_functions()
    run(_admin_sql() + _audit_sql() + _review_sql() + new_functions + GRANTS)


def downgrade() -> None:
    # Only safe while nothing from 0010 has been used: audit rows are append-only and
    # reference the new event types / admins, so real data makes this irreversible.
    _, original_functions = _patched_functions()
    new_types = ",".join(f"'{c}'" for c, *_ in NEW_EVENT_TYPES)
    new_keys = ",".join(f"'{k}'" for k, *_ in NEW_METADATA_KEYS)
    run(
        [
            f"""
            DO $$
            BEGIN
              IF EXISTS (SELECT 1 FROM hamoon.admins)
                 OR EXISTS (SELECT 1 FROM hamoon.audit_events
                             WHERE event_type IN ({new_types}) OR source IN ('web','admin_bot','cli'))
                 OR EXISTS (SELECT 1 FROM hamoon.registration_requests WHERE close_reason IN {q(NEW_CLOSE_REASONS)})
                 OR EXISTS (SELECT 1 FROM hamoon.worker_runs WHERE job = 'review_expiry') THEN
                RAISE EXCEPTION 'downgrade of 0010 refused: admin/review data exists (fix forward instead)';
              END IF;
            END $$
            """,
            *original_functions,
            "DROP TRIGGER a15_subscriptions_resolution ON hamoon.subscriptions",
            "DROP FUNCTION hamoon.subscriptions_resolution_guard()",
            "ALTER TABLE hamoon.subscriptions DROP CONSTRAINT ck_sub_resolution_origin",
            "ALTER TABLE hamoon.subscriptions DROP CONSTRAINT ck_sub_ownership_basis",
            "ALTER TABLE hamoon.subscriptions DROP CONSTRAINT ck_sub_state_source",
            """ALTER TABLE hamoon.subscriptions ADD CONSTRAINT subscriptions_karvar_state_source_check
               CHECK (karvar_state_source = 'verify_otp_response')""",
            """ALTER TABLE hamoon.subscriptions ADD CONSTRAINT subscriptions_ownership_basis_check
               CHECK (ownership_basis = 'otp_verified_by_bot')""",
            "ALTER TABLE hamoon.subscriptions DROP COLUMN origin_resolution_id",
            "ALTER TABLE hamoon.registration_requests DROP CONSTRAINT ck_req_c11e",
            "ALTER TABLE hamoon.registration_requests DROP CONSTRAINT ck_req_c11f",
            "ALTER TABLE hamoon.registration_requests DROP CONSTRAINT ck_req_c11g",
            """ALTER TABLE hamoon.registration_requests ADD CONSTRAINT ck_req_c11e
               CHECK (status <> 'verified' OR close_reason IN ('verify_succeeded'))""",
            """ALTER TABLE hamoon.registration_requests ADD CONSTRAINT ck_req_c11f
               CHECK (status <> 'failed' OR close_reason IN ('not_sent'))""",
            """ALTER TABLE hamoon.registration_requests ADD CONSTRAINT ck_req_c11g
               CHECK (status <> 'expired' OR close_reason IN ('pending_window_elapsed'))""",
            "DROP TRIGGER a15_requests_review_exit ON hamoon.registration_requests",
            "DROP FUNCTION hamoon.requests_review_exit()",
            "DROP TABLE hamoon.review_evidence",
            "DROP TABLE hamoon.review_resolutions",
            "DROP FUNCTION hamoon.review_evidence_guard()",
            "DROP FUNCTION hamoon.review_resolutions_commit_check()",
            "DROP FUNCTION hamoon.review_resolutions_guard()",
            f"DELETE FROM hamoon.audit_event_types WHERE code IN ({new_types})",
            f"DELETE FROM hamoon.audit_metadata_keys WHERE key IN ({new_keys})",
            f"""UPDATE hamoon.audit_metadata_keys SET enum_values = ARRAY(
                  SELECT v FROM unnest(enum_values) v WHERE v NOT IN {q(NEW_CLOSE_REASONS)}) WHERE key = 'close_reason'""",
            """UPDATE hamoon.audit_metadata_keys SET enum_values = ARRAY(
                  SELECT v FROM unnest(enum_values) v WHERE v <> 'review_expiry') WHERE key = 'job'""",
            "ALTER TABLE hamoon.worker_runs DROP CONSTRAINT ck_worker_runs_job",
            """ALTER TABLE hamoon.worker_runs ADD CONSTRAINT worker_runs_job_check
               CHECK (job IN ('recovery','partitions'))""",
            "ALTER TABLE hamoon.audit_event_types DROP CONSTRAINT ck_audit_event_types_category",
            """ALTER TABLE hamoon.audit_event_types ADD CONSTRAINT audit_event_types_category_check CHECK (category IN
               ('user','registration','consent','karvar','review','security','system'))""",
            "DROP INDEX hamoon.ix_audit_events_subject_admin",
            "ALTER TABLE hamoon.audit_events DROP CONSTRAINT fk_audit_events_subject_admin",
            "ALTER TABLE hamoon.audit_events DROP CONSTRAINT fk_audit_events_actor_admin",
            "ALTER TABLE hamoon.audit_events DROP CONSTRAINT ck_audit_events_admin_source",
            "ALTER TABLE hamoon.audit_events DROP CONSTRAINT ck_audit_events_source",
            """ALTER TABLE hamoon.audit_events ADD CONSTRAINT audit_events_source_check
               CHECK (source IN ('bot','worker','migration'))""",
            "ALTER TABLE hamoon.audit_events DROP COLUMN subject_admin_id",
            "DROP TABLE hamoon.admin_sessions",
            "DROP TABLE hamoon.admin_credentials",
            "DROP TABLE hamoon.admins",
            "DROP FUNCTION hamoon.admin_sessions_guard()",
            "DROP FUNCTION hamoon.assert_admin_can(bigint, text[], bigint)",
            "DROP FUNCTION hamoon.admins_commit_check()",
            "DROP FUNCTION hamoon.admins_guard()",
            "DROP FUNCTION hamoon.current_actor_admin()",
        ]
    )
