"""user blocking from the Telegram admin console (additive)

Revision ID: 0011
Revises: 0010

* ``hamoon_runtime`` may update ``users.status`` (active <-> blocked; 'erased' stays
  reserved for a future erasure process and is refused here).
* Every user status change must be audited in the same transaction
  (``admin.user_status_changed``), like admin role/status changes in 0010.
* New permissions ``users.view`` / ``users.manage`` join the audit ``permission`` enum.
* Only an **owner** may create admins or change role / status / Telegram link of
  another admin (0010 also let an admin manage support/viewer; trigger ``a11``).
* ``security.access_denied`` may carry ``reason = user_blocked`` (blocked user refused by the bot).

No table, column or data is removed; the downgrade refuses once the feature was used.
"""

from collections.abc import Sequence

from migrations._sql import run

revision: str = "0011"
down_revision: str | None = "0010"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

USER_STATUSES = ("active", "blocked")
NEW_PERMISSIONS = ("users.view", "users.manage")


def q(values) -> str:
    return "(" + ",".join(f"'{v}'" for v in values) + ")"


def arr(values) -> str:
    return "ARRAY[" + ",".join(f"'{v}'" for v in values) + "]::text[]"


def upgrade() -> None:
    run(
        [
            f"""INSERT INTO hamoon.audit_metadata_keys (key, value_type, enum_values, int_min, int_max, max_items)
               VALUES ('user_status', 'enum', {arr(USER_STATUSES)}, NULL, NULL, NULL),
                      ('from_user_status', 'enum', {arr(USER_STATUSES)}, NULL, NULL, NULL)""",
            f"""UPDATE hamoon.audit_metadata_keys SET enum_values = enum_values || {arr(NEW_PERMISSIONS)}
               WHERE key = 'permission'""",
            """UPDATE hamoon.audit_metadata_keys SET enum_values = enum_values || ARRAY['user_blocked']::text[]
               WHERE key = 'reason'""",
            """INSERT INTO hamoon.audit_event_types (code, category, default_severity, allowed_metadata_keys, user_visible)
               VALUES ('admin.user_status_changed', 'admin', 'warning',
                       ARRAY['from_user_status','user_status']::text[], false)""",
            f"""
            CREATE FUNCTION hamoon.users_status_guard() RETURNS trigger
            LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
            DECLARE
              v_actor bigint := hamoon.current_actor_admin();
            BEGIN
              IF NEW.status IS NOT DISTINCT FROM OLD.status THEN
                RETURN NEW;
              END IF;
              IF NEW.status NOT IN {q(USER_STATUSES)} OR OLD.status NOT IN {q(USER_STATUSES)} THEN
                RAISE EXCEPTION USING ERRCODE = 'check_violation', MESSAGE = 'only active <-> blocked is allowed here';
              END IF;
              IF v_actor IS NULL THEN
                RAISE EXCEPTION USING ERRCODE = 'check_violation', MESSAGE = 'user status changes need an acting admin';
              END IF;
              PERFORM hamoon.assert_admin_can(v_actor, ARRAY['owner','admin']::text[], NULL);
              IF EXISTS (SELECT 1 FROM hamoon.admins a WHERE a.telegram_id = OLD.telegram_id AND a.status = 'active') THEN
                RAISE EXCEPTION USING ERRCODE = 'check_violation',
                  MESSAGE = 'an active admin account cannot be blocked as a user (disable the admin first)';
              END IF;
              RETURN NEW;
            END $$
            """,
            "REVOKE ALL ON FUNCTION hamoon.users_status_guard() FROM PUBLIC",
            """CREATE TRIGGER a15_users_status_guard BEFORE UPDATE OF status ON hamoon.users
               FOR EACH ROW EXECUTE FUNCTION hamoon.users_status_guard()""",
            """
            CREATE FUNCTION hamoon.users_status_audit() RETURNS trigger
            LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
            BEGIN
              IF NEW.status IS DISTINCT FROM OLD.status AND NOT EXISTS (
                   SELECT 1 FROM hamoon.audit_events e
                    WHERE e.tx_id = pg_catalog.pg_current_xact_id() AND e.event_type = 'admin.user_status_changed'
                      AND e.subject_user_id = NEW.id AND e.metadata ->> 'user_status' = NEW.status) THEN
                RAISE EXCEPTION USING ERRCODE = 'integrity_constraint_violation',
                  MESSAGE = 'user status changed without audit event';
              END IF;
              RETURN NULL;
            END $$
            """,
            "REVOKE ALL ON FUNCTION hamoon.users_status_audit() FROM PUBLIC",
            """CREATE CONSTRAINT TRIGGER z90_users_status_audit AFTER UPDATE OF status ON hamoon.users
               DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION hamoon.users_status_audit()""",
            "GRANT UPDATE (status) ON hamoon.users TO hamoon_runtime",
            """
            CREATE FUNCTION hamoon.admins_owner_only() RETURNS trigger
            LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
            DECLARE
              v_actor bigint := hamoon.current_actor_admin();
            BEGIN
              IF v_actor IS NULL THEN
                RETURN NEW;  -- bootstrap / CLI paths stay governed by a10_admins_guard
              END IF;
              IF (TG_OP = 'INSERT' OR (NEW.id <> v_actor AND (NEW.role, NEW.status, NEW.telegram_id)
                    IS DISTINCT FROM (OLD.role, OLD.status, OLD.telegram_id)))
                 AND NOT EXISTS (SELECT 1 FROM hamoon.admins a
                                  WHERE a.id = v_actor AND a.role = 'owner' AND a.status = 'active') THEN
                RAISE EXCEPTION USING ERRCODE = 'insufficient_privilege',
                  MESSAGE = 'only an owner can add admins or change other admins';
              END IF;
              RETURN NEW;
            END $$
            """,
            "REVOKE ALL ON FUNCTION hamoon.admins_owner_only() FROM PUBLIC",
            """CREATE TRIGGER a11_admins_owner_only BEFORE INSERT OR UPDATE ON hamoon.admins
               FOR EACH ROW EXECUTE FUNCTION hamoon.admins_owner_only()""",
        ]
    )


def downgrade() -> None:
    run(
        [
            """
            DO $$
            BEGIN
              IF EXISTS (SELECT 1 FROM hamoon.audit_events WHERE event_type = 'admin.user_status_changed')
                 OR EXISTS (SELECT 1 FROM hamoon.audit_events WHERE metadata ->> 'reason' = 'user_blocked')
                 OR EXISTS (SELECT 1 FROM hamoon.users WHERE status = 'blocked') THEN
                RAISE EXCEPTION 'downgrade of 0011 refused: user blocking was used (fix forward instead)';
              END IF;
            END $$
            """,
            "DROP TRIGGER a11_admins_owner_only ON hamoon.admins",
            "DROP FUNCTION hamoon.admins_owner_only()",
            "REVOKE UPDATE (status) ON hamoon.users FROM hamoon_runtime",
            "DROP TRIGGER z90_users_status_audit ON hamoon.users",
            "DROP FUNCTION hamoon.users_status_audit()",
            "DROP TRIGGER a15_users_status_guard ON hamoon.users",
            "DROP FUNCTION hamoon.users_status_guard()",
            "DELETE FROM hamoon.audit_event_types WHERE code = 'admin.user_status_changed'",
            f"""UPDATE hamoon.audit_metadata_keys SET enum_values = ARRAY(
                  SELECT v FROM unnest(enum_values) v WHERE v NOT IN {q(NEW_PERMISSIONS)}) WHERE key = 'permission'""",
            """UPDATE hamoon.audit_metadata_keys SET enum_values = ARRAY(
                  SELECT v FROM unnest(enum_values) v WHERE v <> 'user_blocked') WHERE key = 'reason'""",
            "DELETE FROM hamoon.audit_metadata_keys WHERE key IN ('user_status','from_user_status')",
        ]
    )
