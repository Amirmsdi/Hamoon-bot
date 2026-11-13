"""audit_events: append-only, monthly partitions, forced system columns, metadata guard

Revision ID: 0004
Revises: 0003

No DEFAULT partition (proposal D-11, fail-closed): an insert into a month
without a partition fails and rolls back the whole business transaction.
``hamoon.audit_ensure_partitions`` creates future months; the bot calls it daily.
"""

from collections.abc import Sequence

from migrations._sql import run

revision: str = "0004"
down_revision: str | None = "0003"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    run(
        [
            "CREATE SEQUENCE hamoon.audit_events_id_seq AS bigint",
            """
            CREATE TABLE hamoon.audit_events (
              id              bigint NOT NULL,
              occurred_at     timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp(),
              tx_id           xid8 NOT NULL DEFAULT pg_catalog.pg_current_xact_id(),
              event_type      text NOT NULL REFERENCES hamoon.audit_event_types (code),
              severity        text NOT NULL CHECK (severity IN ('info','warning','error','critical')),
              actor_type      text NOT NULL CHECK (actor_type IN ('user','admin','system')),
              actor_user_id   bigint,
              actor_admin_id  bigint,
              subject_user_id bigint,
              request_id      bigint,
              subscription_id bigint,
              outcome         text CHECK (outcome IN ('success','failure','denied')),
              http_status     smallint CHECK (http_status BETWEEN 100 AND 599),
              code_extraction text NOT NULL DEFAULT 'not_attempted' CHECK (code_extraction = 'not_attempted'),
              correlation_id  uuid NOT NULL,
              source          text NOT NULL CHECK (source IN ('bot','worker','migration')),
              metadata        jsonb NOT NULL DEFAULT '{}'::jsonb,
              CONSTRAINT pk_audit_events PRIMARY KEY (id, occurred_at),
              CONSTRAINT ck_audit_events_actor_user CHECK (actor_type <> 'user' OR (actor_user_id IS NOT NULL AND actor_admin_id IS NULL)),
              CONSTRAINT ck_audit_events_actor_admin CHECK (actor_type <> 'admin' OR actor_admin_id IS NOT NULL),
              CONSTRAINT ck_audit_events_actor_system CHECK (actor_type <> 'system' OR (actor_user_id IS NULL AND actor_admin_id IS NULL)),
              CONSTRAINT ck_audit_events_metadata CHECK (jsonb_typeof(metadata) = 'object' AND pg_column_size(metadata) <= 4096)
            ) PARTITION BY RANGE (occurred_at)
            """,
            "CREATE INDEX ix_audit_events_subject ON hamoon.audit_events (subject_user_id, occurred_at)",
            "CREATE INDEX ix_audit_events_request ON hamoon.audit_events (request_id, occurred_at)",
            "CREATE INDEX ix_audit_events_type ON hamoon.audit_events (event_type, occurred_at)",
            "CREATE INDEX ix_audit_events_correlation ON hamoon.audit_events (correlation_id)",
            "CREATE INDEX ix_audit_events_tx ON hamoon.audit_events (tx_id, id)",
            "CREATE INDEX ix_audit_events_actor_user ON hamoon.audit_events (actor_user_id, event_type, occurred_at)",
            # System columns: id from a sequence nobody else can use, tx_id forced,
            # occurred_at validated (not rewritten, so partition routing is untouched).
            """
            CREATE FUNCTION hamoon.audit_events_force_system_columns() RETURNS trigger
            LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
            DECLARE
              v_now timestamptz := pg_catalog.clock_timestamp();
            BEGIN
              NEW.id    := pg_catalog.nextval('hamoon.audit_events_id_seq'::pg_catalog.regclass);
              NEW.tx_id := pg_catalog.pg_current_xact_id();
              IF NEW.occurred_at IS NULL
                 OR NEW.occurred_at > v_now
                 OR NEW.occurred_at < v_now - pg_catalog.make_interval(secs => 5) THEN
                RAISE EXCEPTION USING ERRCODE = 'check_violation',
                  MESSAGE = 'audit_events.occurred_at must be server time';
              END IF;
              RETURN NEW;
            END $$
            """,
            "REVOKE ALL ON FUNCTION hamoon.audit_events_force_system_columns() FROM PUBLIC",
            """
            CREATE FUNCTION hamoon.audit_metadata_guard() RETURNS trigger
            LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
            DECLARE
              v_allowed text[];
              k text;
              v jsonb;
              mk record;
              n integer;
              s text;
            BEGIN
              SELECT allowed_metadata_keys INTO v_allowed
                FROM hamoon.audit_event_types WHERE code = NEW.event_type;
              IF NOT FOUND THEN
                RAISE EXCEPTION USING ERRCODE = 'check_violation', MESSAGE = 'unknown audit event type';
              END IF;
              SELECT count(*) INTO n FROM pg_catalog.jsonb_object_keys(NEW.metadata);
              IF n > 16 THEN
                RAISE EXCEPTION USING ERRCODE = 'check_violation', MESSAGE = 'too many metadata keys';
              END IF;
              FOR k, v IN SELECT e.key, e.value FROM pg_catalog.jsonb_each(NEW.metadata) e LOOP
                IF NOT (k = ANY (v_allowed)) THEN
                  RAISE EXCEPTION USING ERRCODE = 'check_violation',
                    MESSAGE = pg_catalog.format('metadata key %s not allowed for %s', k, NEW.event_type);
                END IF;
                SELECT * INTO mk FROM hamoon.audit_metadata_keys WHERE key = k;
                IF NOT FOUND THEN
                  RAISE EXCEPTION USING ERRCODE = 'check_violation', MESSAGE = 'metadata key not in catalog';
                END IF;
                IF mk.value_type = 'enum' THEN
                  IF pg_catalog.jsonb_typeof(v) <> 'string' OR NOT ((v #>> '{}') = ANY (mk.enum_values)) THEN
                    RAISE EXCEPTION USING ERRCODE = 'check_violation', MESSAGE = pg_catalog.format('invalid value for %s', k);
                  END IF;
                ELSIF mk.value_type = 'int' THEN
                  s := v #>> '{}';
                  IF pg_catalog.jsonb_typeof(v) <> 'number' OR s !~ '^-?[0-9]{1,8}$'
                     OR s::bigint < mk.int_min OR s::bigint > mk.int_max THEN
                    RAISE EXCEPTION USING ERRCODE = 'check_violation', MESSAGE = pg_catalog.format('invalid value for %s', k);
                  END IF;
                ELSIF mk.value_type = 'bool' THEN
                  IF pg_catalog.jsonb_typeof(v) <> 'boolean' THEN
                    RAISE EXCEPTION USING ERRCODE = 'check_violation', MESSAGE = pg_catalog.format('invalid value for %s', k);
                  END IF;
                ELSE
                  -- uuid / timestamp / enum_list are not used by any v1 event type.
                  RAISE EXCEPTION USING ERRCODE = 'check_violation', MESSAGE = 'unsupported metadata value type';
                END IF;
              END LOOP;
              RETURN NEW;
            END $$
            """,
            "REVOKE ALL ON FUNCTION hamoon.audit_metadata_guard() FROM PUBLIC",
            """CREATE TRIGGER a10_audit_events_force BEFORE INSERT ON hamoon.audit_events
               FOR EACH ROW EXECUTE FUNCTION hamoon.audit_events_force_system_columns()""",
            """CREATE TRIGGER a20_audit_events_metadata BEFORE INSERT ON hamoon.audit_events
               FOR EACH ROW EXECUTE FUNCTION hamoon.audit_metadata_guard()""",
            """CREATE TRIGGER a00_audit_events_immutable BEFORE UPDATE OR DELETE ON hamoon.audit_events
               FOR EACH ROW EXECUTE FUNCTION hamoon.forbid_modification()""",
            """CREATE TRIGGER a00_audit_events_no_truncate BEFORE TRUNCATE ON hamoon.audit_events
               FOR EACH STATEMENT EXECUTE FUNCTION hamoon.forbid_modification()""",
            # Partition maintenance (creates only current/future months; never drops).
            """
            CREATE FUNCTION hamoon.audit_ensure_partitions(p_months_ahead smallint) RETURNS integer
            LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
            DECLARE
              i integer;
              v_start date;
              v_name text;
              v_created integer := 0;
            BEGIN
              IF p_months_ahead IS NULL OR p_months_ahead < 1 OR p_months_ahead > 24 THEN
                RAISE EXCEPTION 'p_months_ahead must be 1..24';
              END IF;
              FOR i IN 0 .. p_months_ahead LOOP
                v_start := (pg_catalog.date_trunc('month', pg_catalog.now() AT TIME ZONE 'UTC')
                            + pg_catalog.make_interval(months => i))::date;
                v_name := 'audit_events_y' || pg_catalog.to_char(v_start, 'YYYY') || 'm' || pg_catalog.to_char(v_start, 'MM');
                IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_class c
                               JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                               WHERE n.nspname = 'hamoon' AND c.relname = v_name) THEN
                  EXECUTE pg_catalog.format(
                    'CREATE TABLE hamoon.%I PARTITION OF hamoon.audit_events FOR VALUES FROM (%L) TO (%L)',
                    v_name,
                    (v_start::timestamp AT TIME ZONE 'UTC'),
                    ((v_start + pg_catalog.make_interval(months => 1))::timestamp AT TIME ZONE 'UTC'));
                  EXECUTE pg_catalog.format(
                    'CREATE TRIGGER a00_no_truncate BEFORE TRUNCATE ON hamoon.%I '
                    'FOR EACH STATEMENT EXECUTE FUNCTION hamoon.forbid_modification()', v_name);
                  v_created := v_created + 1;
                END IF;
              END LOOP;
              RETURN v_created;
            END $$
            """,
            "REVOKE ALL ON FUNCTION hamoon.audit_ensure_partitions(smallint) FROM PUBLIC",
            "GRANT EXECUTE ON FUNCTION hamoon.audit_ensure_partitions(smallint) TO hamoon_runtime",
            "SELECT hamoon.audit_ensure_partitions(2::smallint)",
            "GRANT SELECT ON hamoon.audit_events TO hamoon_runtime",
            """GRANT INSERT (event_type, severity, actor_type, actor_user_id, actor_admin_id, subject_user_id,
                              request_id, subscription_id, outcome, http_status, correlation_id, source, metadata)
               ON hamoon.audit_events TO hamoon_runtime""",
        ]
    )


def downgrade() -> None:
    # Dropping audit history requires the table owner and is irreversible.
    run(
        [
            "DROP TABLE hamoon.audit_events",
            "DROP FUNCTION hamoon.audit_ensure_partitions(smallint)",
            "DROP FUNCTION hamoon.audit_metadata_guard()",
            "DROP FUNCTION hamoon.audit_events_force_system_columns()",
            "DROP SEQUENCE hamoon.audit_events_id_seq",
        ]
    )
