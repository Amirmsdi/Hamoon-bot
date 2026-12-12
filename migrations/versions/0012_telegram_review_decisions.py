"""final review decisions from the Telegram admin console (TOTP step-up, single-use sessions)

Revision ID: 0012
Revises: 0011

Every rule of 0010 stays in force (two admins, proposer never decides, owner/admin only,
active MFA session of the decider, official evidence, 7-day expiry, review-state and
Karvar-window checks, append-only audit). 0012 adds a second decision *channel* and makes
it stricter than the web one:

* ``admin_sessions.channel`` ('web' | 'admin_bot') + ``telegram_id`` + ``mfa_totp_step``.
  An ``admin_bot`` session belongs to the admin's linked Telegram id, lives at most
  5 minutes, reaches stage 'mfa' only together with the TOTP step that was just consumed
  (``mfa_totp_step = admin_credentials.totp_last_step``, unique per admin -> a code can
  never open two sessions), channel/identity are immutable, and the session MUST be
  revoked ('single_use') in the transaction that created it (deferred check).
* ``review_resolutions.decided_source`` may be 'admin_bot' only with an ``admin_bot``
  session of the same Telegram identity; one decision per bot session; the session must
  be revoked as single-use when the decision commits.
* ``admin_credentials.password_hash`` may be NULL = Telegram-only admin: password login is
  impossible and can never be switched on later (no NULL -> value update); NULL is allowed
  only for admins that have a linked Telegram id.
* Audit catalog: ``auth.totp_reset``; ``auth_failure`` += 'rate_limited'.

The source name 'admin_bot' (0010) is kept on purpose: it already appears in append-only
audit rows and in the 0010 enums, so renaming it would require rewriting audit history.
The downgrade refuses as soon as any of these features was used.
"""

from collections.abc import Sequence

from migrations._sql import run

revision: str = "0012"
down_revision: str | None = "0011"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

CHANNELS = ("web", "admin_bot")
BOT_SESSION_TTL = "5 minutes"
OLD_REVOKE_REASONS = ("logout", "admin_revoked", "admin_disabled", "replaced")
REVOKE_REASONS = (*OLD_REVOKE_REASONS, "single_use")
NEW_AUTH_FAILURES = ("rate_limited",)
NEW_EVENT_TYPES = (("auth.totp_reset", "auth", "warning", "", False),)
REJECT = "RAISE EXCEPTION USING ERRCODE = 'check_violation', MESSAGE ="


def q(values) -> str:
    return "(" + ",".join(f"'{v}'" for v in values) + ")"


def arr(values) -> str:
    return "ARRAY[" + ",".join(f"'{v}'" for v in values) + "]::text[]"


def _sessions() -> list[str]:
    return [
        f"""ALTER TABLE hamoon.admin_sessions
              ADD COLUMN channel text NOT NULL DEFAULT 'web' CONSTRAINT ck_as_channel CHECK (channel IN {q(CHANNELS)}),
              ADD COLUMN telegram_id bigint,
              ADD COLUMN mfa_totp_step bigint CONSTRAINT ck_as_totp_step CHECK (mfa_totp_step >= 0)""",
        """ALTER TABLE hamoon.admin_sessions ADD CONSTRAINT ck_as_channel_identity
             CHECK ((channel = 'admin_bot') = (telegram_id IS NOT NULL))""",
        f"""ALTER TABLE hamoon.admin_sessions ADD CONSTRAINT ck_as_bot_ttl
             CHECK (channel <> 'admin_bot' OR expires_at <= created_at + interval '{BOT_SESSION_TTL}')""",
        """ALTER TABLE hamoon.admin_sessions ADD CONSTRAINT ck_as_bot_step
             CHECK (channel <> 'admin_bot' OR (stage = 'mfa') = (mfa_totp_step IS NOT NULL))""",
        "ALTER TABLE hamoon.admin_sessions DROP CONSTRAINT admin_sessions_revoke_reason_check",
        f"""ALTER TABLE hamoon.admin_sessions ADD CONSTRAINT ck_as_revoke_reason
             CHECK (revoke_reason IN {q(REVOKE_REASONS)})""",
        """CREATE UNIQUE INDEX ux_as_bot_totp_step ON hamoon.admin_sessions (admin_id, mfa_totp_step)
             WHERE channel = 'admin_bot'""",
        f"""
        CREATE FUNCTION hamoon.admin_sessions_channel_guard() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
        DECLARE
          v_step bigint;
          v_confirmed timestamptz;
        BEGIN
          IF TG_OP = 'INSERT' THEN
            IF NEW.mfa_totp_step IS NOT NULL THEN
              {REJECT} 'a session starts without a TOTP step';
            END IF;
            IF NEW.channel = 'admin_bot' AND NOT EXISTS (
                 SELECT 1 FROM hamoon.admins a
                  WHERE a.id = NEW.admin_id AND a.status = 'active' AND a.telegram_id = NEW.telegram_id) THEN
              {REJECT} 'a Telegram session must belong to the active admin linked to that Telegram id';
            END IF;
            RETURN NEW;
          END IF;
          IF (NEW.channel, NEW.telegram_id) IS DISTINCT FROM (OLD.channel, OLD.telegram_id) THEN
            {REJECT} 'session channel and Telegram id are immutable';
          END IF;
          IF NEW.mfa_totp_step IS DISTINCT FROM OLD.mfa_totp_step THEN
            IF OLD.mfa_totp_step IS NOT NULL OR OLD.stage <> 'password' OR NEW.stage <> 'mfa'
               OR NEW.channel <> 'admin_bot' THEN
              {REJECT} 'the TOTP step is set once, when a Telegram session reaches MFA';
            END IF;
          END IF;
          IF NEW.channel = 'admin_bot' AND OLD.stage = 'password' AND NEW.stage = 'mfa' THEN
            SELECT totp_last_step, totp_confirmed_at INTO v_step, v_confirmed
              FROM hamoon.admin_credentials WHERE admin_id = NEW.admin_id;
            IF v_confirmed IS NULL OR v_step IS NULL OR NEW.mfa_totp_step IS DISTINCT FROM v_step THEN
              {REJECT} 'Telegram MFA requires the TOTP step consumed in this transaction';
            END IF;
            IF NOT EXISTS (SELECT 1 FROM hamoon.admins a
                            WHERE a.id = NEW.admin_id AND a.status = 'active' AND a.telegram_id = NEW.telegram_id) THEN
              {REJECT} 'Telegram identity of the session no longer matches the admin';
            END IF;
          END IF;
          RETURN NEW;
        END $$
        """,
        "REVOKE ALL ON FUNCTION hamoon.admin_sessions_channel_guard() FROM PUBLIC",
        """CREATE TRIGGER a11_admin_sessions_channel_guard BEFORE INSERT OR UPDATE ON hamoon.admin_sessions
           FOR EACH ROW EXECUTE FUNCTION hamoon.admin_sessions_channel_guard()""",
        """
        CREATE FUNCTION hamoon.admin_sessions_single_use_check() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
        BEGIN
          IF NEW.channel = 'admin_bot' AND NOT EXISTS (
               SELECT 1 FROM hamoon.admin_sessions s
                WHERE s.id = NEW.id AND s.revoked_at IS NOT NULL AND s.revoke_reason = 'single_use') THEN
            RAISE EXCEPTION USING ERRCODE = 'integrity_constraint_violation',
              MESSAGE = 'a Telegram MFA session must be used once and revoked in the same transaction';
          END IF;
          RETURN NULL;
        END $$
        """,
        "REVOKE ALL ON FUNCTION hamoon.admin_sessions_single_use_check() FROM PUBLIC",
        """CREATE CONSTRAINT TRIGGER z91_admin_sessions_single_use AFTER INSERT ON hamoon.admin_sessions
           DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION hamoon.admin_sessions_single_use_check()""",
        "GRANT UPDATE (mfa_totp_step) ON hamoon.admin_sessions TO hamoon_runtime",
    ]


def _resolutions() -> list[str]:
    return [
        "ALTER TABLE hamoon.review_resolutions DROP CONSTRAINT review_resolutions_decided_source_check",
        f"""ALTER TABLE hamoon.review_resolutions ADD CONSTRAINT ck_rr_decided_source
             CHECK (decided_source IN {q(CHANNELS)})""",
        """CREATE UNIQUE INDEX ux_rr_bot_session_once ON hamoon.review_resolutions (decided_session_id)
             WHERE decided_source = 'admin_bot'""",
        f"""
        CREATE FUNCTION hamoon.review_resolutions_channel_guard() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
        DECLARE
          s record;
        BEGIN
          IF TG_OP = 'UPDATE' AND NEW.state IN ('approved','rejected') THEN
            SELECT channel, telegram_id, mfa_totp_step, admin_id INTO s
              FROM hamoon.admin_sessions WHERE id = NEW.decided_session_id;
            IF NOT FOUND OR s.channel IS DISTINCT FROM NEW.decided_source OR s.admin_id <> NEW.decided_by_admin_id THEN
              {REJECT} 'the decision channel must match the decider''s MFA session';
            END IF;
            IF NEW.decided_source = 'admin_bot' AND (s.mfa_totp_step IS NULL OR NOT EXISTS (
                 SELECT 1 FROM hamoon.admins a
                  WHERE a.id = NEW.decided_by_admin_id AND a.telegram_id = s.telegram_id)) THEN
              {REJECT} 'a Telegram decision needs a TOTP session of the deciding admin''s Telegram account';
            END IF;
          END IF;
          RETURN NEW;
        END $$
        """,
        "REVOKE ALL ON FUNCTION hamoon.review_resolutions_channel_guard() FROM PUBLIC",
        """CREATE TRIGGER a11_review_resolutions_channel_guard BEFORE UPDATE ON hamoon.review_resolutions
           FOR EACH ROW EXECUTE FUNCTION hamoon.review_resolutions_channel_guard()""",
        """
        CREATE FUNCTION hamoon.review_resolutions_bot_session_check() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
        BEGIN
          IF NEW.decided_source = 'admin_bot' AND NOT EXISTS (
               SELECT 1 FROM hamoon.admin_sessions s
                WHERE s.id = NEW.decided_session_id AND s.revoke_reason = 'single_use') THEN
            RAISE EXCEPTION USING ERRCODE = 'integrity_constraint_violation',
              MESSAGE = 'the Telegram MFA session must be revoked when the decision commits';
          END IF;
          RETURN NULL;
        END $$
        """,
        "REVOKE ALL ON FUNCTION hamoon.review_resolutions_bot_session_check() FROM PUBLIC",
        """CREATE CONSTRAINT TRIGGER z91_review_resolutions_bot_session AFTER UPDATE ON hamoon.review_resolutions
           DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION hamoon.review_resolutions_bot_session_check()""",
    ]


def _credentials() -> list[str]:
    return [
        "ALTER TABLE hamoon.admin_credentials ALTER COLUMN password_hash DROP NOT NULL",
        f"""
        CREATE FUNCTION hamoon.admin_credentials_password_guard() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
        BEGIN
          IF TG_OP = 'INSERT' THEN
            IF NEW.password_hash IS NULL AND NOT EXISTS (
                 SELECT 1 FROM hamoon.admins a WHERE a.id = NEW.admin_id AND a.telegram_id IS NOT NULL) THEN
              {REJECT} 'only an admin with a linked Telegram account can be Telegram-only (no password)';
            END IF;
            RETURN NEW;
          END IF;
          IF (OLD.password_hash IS NULL) <> (NEW.password_hash IS NULL) THEN
            {REJECT} 'password login of an admin cannot be switched on or off';
          END IF;
          RETURN NEW;
        END $$
        """,
        "REVOKE ALL ON FUNCTION hamoon.admin_credentials_password_guard() FROM PUBLIC",
        """CREATE TRIGGER a11_admin_credentials_password_guard BEFORE INSERT OR UPDATE ON hamoon.admin_credentials
           FOR EACH ROW EXECUTE FUNCTION hamoon.admin_credentials_password_guard()""",
    ]


def _catalog() -> list[str]:
    rows = ",".join(f"('{c}','{cat}','{sev}',{arr(k.split(',')) if k else 'ARRAY[]::text[]'},{str(v).lower()})"
                    for c, cat, sev, k, v in NEW_EVENT_TYPES)
    return [
        f"""UPDATE hamoon.audit_metadata_keys SET enum_values = enum_values || {arr(NEW_AUTH_FAILURES)}
             WHERE key = 'auth_failure'""",
        f"""INSERT INTO hamoon.audit_event_types (code, category, default_severity, allowed_metadata_keys, user_visible)
             VALUES {rows}""",
    ]


def upgrade() -> None:
    run(_catalog() + _sessions() + _resolutions() + _credentials())


def downgrade() -> None:
    types = ",".join(f"'{c}'" for c, *_ in NEW_EVENT_TYPES)
    run(
        [
            f"""
            DO $$
            BEGIN
              IF EXISTS (SELECT 1 FROM hamoon.admin_sessions WHERE channel = 'admin_bot' OR revoke_reason = 'single_use')
                 OR EXISTS (SELECT 1 FROM hamoon.review_resolutions WHERE decided_source = 'admin_bot')
                 OR EXISTS (SELECT 1 FROM hamoon.admin_credentials WHERE password_hash IS NULL)
                 OR EXISTS (SELECT 1 FROM hamoon.audit_events
                             WHERE event_type IN ({types}) OR metadata ->> 'auth_failure' IN {q(NEW_AUTH_FAILURES)}) THEN
                RAISE EXCEPTION 'downgrade of 0012 refused: Telegram decisions / TOTP data exist (fix forward instead)';
              END IF;
            END $$
            """,
            "DROP TRIGGER a11_admin_credentials_password_guard ON hamoon.admin_credentials",
            "DROP FUNCTION hamoon.admin_credentials_password_guard()",
            "ALTER TABLE hamoon.admin_credentials ALTER COLUMN password_hash SET NOT NULL",
            "DROP TRIGGER z91_review_resolutions_bot_session ON hamoon.review_resolutions",
            "DROP FUNCTION hamoon.review_resolutions_bot_session_check()",
            "DROP TRIGGER a11_review_resolutions_channel_guard ON hamoon.review_resolutions",
            "DROP FUNCTION hamoon.review_resolutions_channel_guard()",
            "DROP INDEX hamoon.ux_rr_bot_session_once",
            "ALTER TABLE hamoon.review_resolutions DROP CONSTRAINT ck_rr_decided_source",
            """ALTER TABLE hamoon.review_resolutions ADD CONSTRAINT review_resolutions_decided_source_check
                 CHECK (decided_source = 'web')""",
            "REVOKE UPDATE (mfa_totp_step) ON hamoon.admin_sessions FROM hamoon_runtime",
            "DROP TRIGGER z91_admin_sessions_single_use ON hamoon.admin_sessions",
            "DROP FUNCTION hamoon.admin_sessions_single_use_check()",
            "DROP TRIGGER a11_admin_sessions_channel_guard ON hamoon.admin_sessions",
            "DROP FUNCTION hamoon.admin_sessions_channel_guard()",
            "DROP INDEX hamoon.ux_as_bot_totp_step",
            "ALTER TABLE hamoon.admin_sessions DROP CONSTRAINT ck_as_revoke_reason",
            f"""ALTER TABLE hamoon.admin_sessions ADD CONSTRAINT admin_sessions_revoke_reason_check
                 CHECK (revoke_reason IN {q(OLD_REVOKE_REASONS)})""",
            """ALTER TABLE hamoon.admin_sessions DROP CONSTRAINT ck_as_bot_step, DROP CONSTRAINT ck_as_bot_ttl,
                 DROP CONSTRAINT ck_as_channel_identity, DROP COLUMN mfa_totp_step, DROP COLUMN telegram_id,
                 DROP COLUMN channel""",
            f"DELETE FROM hamoon.audit_event_types WHERE code IN ({types})",
            f"""UPDATE hamoon.audit_metadata_keys SET enum_values = ARRAY(
                  SELECT v FROM unnest(enum_values) v WHERE v NOT IN {q(NEW_AUTH_FAILURES)}) WHERE key = 'auth_failure'""",
        ]
    )
