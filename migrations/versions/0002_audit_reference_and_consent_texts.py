"""audit reference tables (event types, metadata keys) and consent_texts

Revision ID: 0002
Revises: 0001
"""

from collections.abc import Sequence

from migrations._sql import run

revision: str = "0002"
down_revision: str | None = "0001"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

STATUSES = (
    "awaiting_consent,submitting,awaiting_access_confirmation,awaiting_otp,verifying,"
    "submission_unknown,withdrawn,verification_unknown,needs_review,verified,failed,expired,cancelled"
)
HOLD_REASONS = (
    "submit_4xx_unclassified,submit_401,submit_5xx,submit_timeout,submit_connection_lost,"
    "submit_stale_inflight,submit_success_without_valid_mobile,submit_success_invalid_body,"
    "submit_success_status_not_true,verify_unclassified_limit_reached,"
    "abandoned_after_unclassified_rejection,expired_after_unclassified_rejection,"
    "verify_4xx_unclassified,verify_401,verify_5xx,verify_timeout,verify_connection_lost,verify_success_invalid_body,"
    "verify_status_not_true,verify_stale_inflight"
)
CLOSE_REASONS = (
    "verify_succeeded,not_sent,pending_window_elapsed,consent_declined,"
    "user_cancelled_before_submit,consent_inactivity_timeout,withdrawn_window_elapsed"
)


def _arr(csv: str) -> str:
    return "ARRAY[" + ",".join(f"'{v}'" for v in csv.split(",")) + "]::text[]"


METADATA_KEYS = [
    # key, value_type, enum_values, int_min, int_max, max_items
    ("from_status", "enum", _arr(STATUSES), None, None, None),
    ("to_status", "enum", _arr(STATUSES), None, None, None),
    ("hold_reason", "enum", _arr(HOLD_REASONS), None, None, None),
    ("close_reason", "enum", _arr(CLOSE_REASONS), None, None, None),
    ("endpoint", "enum", _arr("login,submit_key,verify_otp"), None, None, None),
    ("outcome_class", "enum", _arr("success,rejected,invalid_response,not_sent,outcome_unknown"), None, None, None),
    ("call_category", "enum", _arr("success,definite_failure,not_sent,unknown"), None, None, None),
    ("transport_phase", "enum", _arr("not_sent,sent_no_response,response_received"), None, None, None),
    ("http_status", "int", "NULL", 100, 599, None),
    ("latency_ms", "int", "NULL", 0, 600000, None),
    ("unclassified_count", "int", "NULL", 0, 3, None),
    ("limit_value", "int", "NULL", 0, 10, None),
    ("limit_source", "enum", _arr("bot_internal_policy"), None, None, None),
    ("job", "enum", _arr("recovery,partitions"), None, None, None),
    ("checked", "int", "NULL", 0, 1000000, None),
    ("succeeded", "int", "NULL", 0, 1000000, None),
    ("failed", "int", "NULL", 0, 1000000, None),
    ("consent_version", "enum", _arr("test-internal-1"), None, None, None),
    ("decision", "enum", _arr("accepted,declined"), None, None, None),
    ("reason", "enum", _arr("not_allowlisted,envelope_invalid,login_failed"), None, None, None),
]

EVENT_TYPES = [
    # code, category, severity, allowed keys, user_visible
    ("user.first_start", "user", "info", "", False),
    ("user.restart", "user", "info", "", False),
    ("security.access_denied", "security", "warning", "reason", False),
    ("security.crypto_failure", "security", "critical", "reason", False),
    ("consent.recorded", "consent", "info", "decision,consent_version", True),
    ("registration.created", "registration", "info", "to_status", True),
    (
        "registration.status_changed",
        "registration",
        "info",
        "from_status,to_status,hold_reason,close_reason,unclassified_count,limit_value,limit_source",
        True,
    ),
    ("registration.withdrawal_intent", "registration", "info", "from_status", True),
    (
        "karvar.call",
        "karvar",
        "info",
        "endpoint,outcome_class,call_category,transport_phase,http_status,latency_ms",
        False,
    ),
    ("review.case_opened", "review", "warning", "to_status,hold_reason", False),
    ("system.worker_run", "system", "info", "job,checked,succeeded,failed", False),
]


def _lit(v):
    return "NULL" if v is None else str(v)


def upgrade() -> None:
    stmts = [
        """
        CREATE TABLE hamoon.audit_metadata_keys (
          key         text PRIMARY KEY CHECK (key ~ '^[a-z][a-z0-9_]{0,31}$'),
          value_type  text NOT NULL CHECK (value_type IN ('enum','int','bool','uuid','timestamp','enum_list')),
          enum_values text[],
          int_min     bigint,
          int_max     bigint,
          max_items   smallint,
          CONSTRAINT ck_amk_enum CHECK ((value_type IN ('enum','enum_list')) = (enum_values IS NOT NULL)),
          CONSTRAINT ck_amk_enum_nonempty CHECK (enum_values IS NULL OR cardinality(enum_values) > 0),
          CONSTRAINT ck_amk_int CHECK ((value_type = 'int') = (int_min IS NOT NULL AND int_max IS NOT NULL)),
          CONSTRAINT ck_amk_int_range CHECK (int_min IS NULL OR (int_min >= -10000000 AND int_max <= 10000000 AND int_min <= int_max)),
          CONSTRAINT ck_amk_list CHECK ((value_type = 'enum_list') = (max_items IS NOT NULL)),
          CONSTRAINT ck_amk_forbidden CHECK (key NOT IN ('code','error_code','observed_code','code_unregistered',
            'otp','password','token','access_token','refresh_token','authorization','mobile','phone','keyno',
            'telegram_id','name','address','message','body'))
        )
        """,
        """
        CREATE TABLE hamoon.audit_event_types (
          code                  text PRIMARY KEY CHECK (code ~ '^[a-z_]+\\.[a-z_]+$'),
          category              text NOT NULL CHECK (category IN ('user','registration','consent','karvar','review','security','system')),
          default_severity      text NOT NULL CHECK (default_severity IN ('info','warning','error','critical')),
          allowed_metadata_keys text[] NOT NULL DEFAULT '{}',
          user_visible          boolean NOT NULL DEFAULT false,
          introduced_at         timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp()
        )
        """,
        """
        CREATE TABLE hamoon.consent_texts (
          id           bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
          kind         text NOT NULL CHECK (kind IN ('registration','hide_subscription')),
          version      text NOT NULL CHECK (version ~ '^[a-z0-9._-]{1,32}$'),
          body         text NOT NULL CHECK (char_length(body) BETWEEN 1 AND 4000),
          body_sha256  bytea NOT NULL CHECK (octet_length(body_sha256) = 32),
          published_at timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp(),
          retired_at   timestamptz,
          CONSTRAINT uq_consent_texts_kind_version UNIQUE (kind, version),
          CONSTRAINT uq_consent_texts_id_kind UNIQUE (id, kind),
          CONSTRAINT ck_consent_texts_hash CHECK (body_sha256 = pg_catalog.sha256(convert_to(body, 'UTF8')))
        )
        """,
        "CREATE UNIQUE INDEX uq_consent_texts_one_active ON hamoon.consent_texts (kind) WHERE retired_at IS NULL",
        # consent_texts: only retired_at may change, once.
        """
        CREATE FUNCTION hamoon.consent_texts_guard() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
        BEGIN
          IF (NEW.id, NEW.kind, NEW.version, NEW.body, NEW.body_sha256, NEW.published_at)
             IS DISTINCT FROM (OLD.id, OLD.kind, OLD.version, OLD.body, OLD.body_sha256, OLD.published_at)
             OR OLD.retired_at IS NOT NULL THEN
            RAISE EXCEPTION USING ERRCODE = 'insufficient_privilege', MESSAGE = 'consent_texts are immutable';
          END IF;
          RETURN NEW;
        END $$
        """,
        "REVOKE ALL ON FUNCTION hamoon.consent_texts_guard() FROM PUBLIC",
        """CREATE TRIGGER a10_consent_texts_guard BEFORE UPDATE ON hamoon.consent_texts
           FOR EACH ROW EXECUTE FUNCTION hamoon.consent_texts_guard()""",
        """CREATE TRIGGER a00_consent_texts_no_delete BEFORE DELETE ON hamoon.consent_texts
           FOR EACH ROW EXECUTE FUNCTION hamoon.forbid_modification()""",
        """CREATE TRIGGER a00_consent_texts_no_truncate BEFORE TRUNCATE ON hamoon.consent_texts
           FOR EACH STATEMENT EXECUTE FUNCTION hamoon.forbid_modification()""",
        "GRANT SELECT ON hamoon.audit_metadata_keys, hamoon.audit_event_types, hamoon.consent_texts TO hamoon_runtime",
    ]
    for key, vtype, enums, imin, imax, maxi in METADATA_KEYS:
        stmts.append(
            "INSERT INTO hamoon.audit_metadata_keys (key, value_type, enum_values, int_min, int_max, max_items) "
            f"VALUES ('{key}', '{vtype}', {enums}, {_lit(imin)}, {_lit(imax)}, {_lit(maxi)})"
        )
    for code, cat, sev, keys, visible in EVENT_TYPES:
        arr = _arr(keys) if keys else "'{}'::text[]"
        stmts.append(
            "INSERT INTO hamoon.audit_event_types (code, category, default_severity, allowed_metadata_keys, user_visible) "
            f"VALUES ('{code}', '{cat}', '{sev}', {arr}, {str(visible).lower()})"
        )
    run(stmts)


def downgrade() -> None:
    run(
        [
            "DROP TABLE hamoon.consent_texts",
            "DROP FUNCTION hamoon.consent_texts_guard()",
            "DROP TABLE hamoon.audit_event_types",
            "DROP TABLE hamoon.audit_metadata_keys",
        ]
    )
