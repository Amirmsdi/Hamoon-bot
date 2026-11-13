"""karvar_api_calls (sanitized call metadata) and worker_runs

Revision ID: 0008
Revises: 0007

karvar_api_calls has no free-text column: no body, OTP, token, mobile or
address can be stored.
"""

from collections.abc import Sequence

from migrations._sql import run

revision: str = "0008"
down_revision: str | None = "0007"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

DOC_KEYS = (
    "ARRAY['access_token','details','expires_in','message','refresh_expires_in',"
    "'refresh_token','status','token_type']::text[]"
)


def upgrade() -> None:
    run(
        [
            """
            CREATE FUNCTION hamoon.is_sorted_unique(p text[]) RETURNS boolean
            LANGUAGE sql IMMUTABLE STRICT SET search_path = pg_catalog, pg_temp AS $$
              SELECT p = ARRAY(SELECT DISTINCT x COLLATE "C" FROM unnest(p) AS t(x) ORDER BY 1)
            $$
            """,
            "REVOKE ALL ON FUNCTION hamoon.is_sorted_unique(text[]) FROM PUBLIC",
            "GRANT EXECUTE ON FUNCTION hamoon.is_sorted_unique(text[]) TO hamoon_runtime",
            f"""
            CREATE TABLE hamoon.karvar_api_calls (
              id                      bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
              request_id              bigint REFERENCES hamoon.registration_requests (id),
              endpoint                text NOT NULL CHECK (endpoint IN ('login','submit_key','verify_otp')),
              transport_phase         text NOT NULL CHECK (transport_phase IN ('not_sent','sent_no_response','response_received')),
              outcome_class           text NOT NULL CHECK (outcome_class IN
                                        ('success','rejected','invalid_response','not_sent','outcome_unknown')),
              exception_class         text CHECK (exception_class IN ('ConnectError','ConnectTimeout','PoolTimeout',
                                        'ReadTimeout','ReadError','WriteError','WriteTimeout','RemoteProtocolError','Other')),
              http_status             smallint CHECK (http_status BETWEEN 100 AND 599),
              content_type_class      text CHECK (content_type_class IN ('json','html','text','empty','other')),
              body_size_bucket        text CHECK (body_size_bucket IN ('0','lt_1kb','1kb_to_16kb','gt_16kb')),
              json_shape              text CHECK (json_shape IN ('object','array','scalar','invalid')),
              json_top_level_keys     text[],
              json_unlisted_key_count smallint CHECK (json_unlisted_key_count BETWEEN 0 AND 1000),
              latency_ms              integer NOT NULL CHECK (latency_ms BETWEEN 0 AND 600000),
              code_extraction         text NOT NULL DEFAULT 'not_attempted' CHECK (code_extraction = 'not_attempted'),
              correlation_id          uuid NOT NULL UNIQUE,
              started_at              timestamptz NOT NULL,
              finished_at             timestamptz NOT NULL,
              recorded_at             timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp(),
              CONSTRAINT ck_kac_request CHECK ((endpoint = 'login') = (request_id IS NULL)),
              CONSTRAINT ck_kac_time CHECK (finished_at >= started_at),
              CONSTRAINT ck_kac_http CHECK ((transport_phase = 'response_received') = (http_status IS NOT NULL)),
              CONSTRAINT ck_kac_ctype CHECK ((transport_phase = 'response_received') = (content_type_class IS NOT NULL)),
              CONSTRAINT ck_kac_size CHECK ((transport_phase = 'response_received') = (body_size_bucket IS NOT NULL)),
              CONSTRAINT ck_kac_empty CHECK (body_size_bucket IS NULL OR (body_size_bucket = '0') = (content_type_class = 'empty')),
              CONSTRAINT ck_kac_shape CHECK ((json_shape IS NOT NULL) = (content_type_class IS NOT DISTINCT FROM 'json')),
              CONSTRAINT ck_kac_keys_presence CHECK ((json_shape IS NOT DISTINCT FROM 'object') = (json_top_level_keys IS NOT NULL)),
              CONSTRAINT ck_kac_unlisted_presence CHECK ((json_shape IS NOT DISTINCT FROM 'object') = (json_unlisted_key_count IS NOT NULL)),
              CONSTRAINT ck_kac_keys_dims CHECK (json_top_level_keys IS NULL OR cardinality(json_top_level_keys) = 0
                OR (array_ndims(json_top_level_keys) = 1 AND array_lower(json_top_level_keys, 1) = 1)),
              CONSTRAINT ck_kac_keys_nonnull CHECK (json_top_level_keys IS NULL OR array_position(json_top_level_keys, NULL) IS NULL),
              CONSTRAINT ck_kac_keys_count CHECK (json_top_level_keys IS NULL OR cardinality(json_top_level_keys) <= 8),
              CONSTRAINT ck_kac_keys_allowed CHECK (json_top_level_keys IS NULL OR json_top_level_keys <@ {DOC_KEYS}),
              CONSTRAINT ck_kac_keys_sorted CHECK (json_top_level_keys IS NULL OR hamoon.is_sorted_unique(json_top_level_keys)),
              CONSTRAINT ck_kac_not_sent CHECK (transport_phase <> 'not_sent'
                OR exception_class IN ('ConnectError','ConnectTimeout','PoolTimeout')),
              CONSTRAINT ck_kac_outcome_phase CHECK ((outcome_class = 'not_sent') = (transport_phase = 'not_sent')),
              CONSTRAINT ck_kac_outcome_response CHECK (outcome_class NOT IN ('success','rejected','invalid_response')
                OR transport_phase = 'response_received')
            )
            """,
            "CREATE INDEX ix_kac_request ON hamoon.karvar_api_calls (request_id, started_at)",
            "CREATE INDEX ix_kac_endpoint_time ON hamoon.karvar_api_calls (endpoint, started_at)",
            """CREATE TRIGGER a00_kac_immutable BEFORE UPDATE OR DELETE ON hamoon.karvar_api_calls
               FOR EACH ROW EXECUTE FUNCTION hamoon.forbid_modification()""",
            """CREATE TRIGGER a00_kac_no_truncate BEFORE TRUNCATE ON hamoon.karvar_api_calls
               FOR EACH STATEMENT EXECUTE FUNCTION hamoon.forbid_modification()""",
            """
            CREATE TABLE hamoon.worker_runs (
              id              bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
              job             text NOT NULL CHECK (job IN ('recovery','partitions')),
              status          text NOT NULL DEFAULT 'running' CHECK (status IN ('running','succeeded','failed')),
              started_at      timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp(),
              finished_at     timestamptz,
              checked_count   integer NOT NULL DEFAULT 0 CHECK (checked_count >= 0),
              succeeded_count integer NOT NULL DEFAULT 0 CHECK (succeeded_count >= 0),
              failed_count    integer NOT NULL DEFAULT 0 CHECK (failed_count >= 0),
              error_class     text CHECK (error_class ~ '^[A-Za-z][A-Za-z0-9_]{0,63}$'),
              CONSTRAINT ck_wr_finished CHECK ((status = 'running') = (finished_at IS NULL)),
              CONSTRAINT ck_wr_error CHECK (status = 'failed' OR error_class IS NULL),
              CONSTRAINT ck_wr_time CHECK (finished_at IS NULL OR finished_at >= started_at)
            )
            """,
            # at most one running instance per job (concurrent runs fail on insert)
            "CREATE UNIQUE INDEX uq_worker_runs_one_running ON hamoon.worker_runs (job) WHERE status = 'running'",
            "CREATE INDEX ix_worker_runs_job_time ON hamoon.worker_runs (job, started_at DESC)",
            """CREATE TRIGGER a00_worker_runs_no_delete BEFORE DELETE ON hamoon.worker_runs
               FOR EACH ROW EXECUTE FUNCTION hamoon.forbid_modification()""",
            "GRANT SELECT, INSERT ON hamoon.karvar_api_calls, hamoon.worker_runs TO hamoon_runtime",
            """GRANT UPDATE (status, finished_at, checked_count, succeeded_count, failed_count, error_class)
               ON hamoon.worker_runs TO hamoon_runtime""",
        ]
    )


def downgrade() -> None:
    run(
        [
            "DROP TABLE hamoon.worker_runs",
            "DROP TABLE hamoon.karvar_api_calls",
            "DROP FUNCTION hamoon.is_sorted_unique(text[])",
        ]
    )
