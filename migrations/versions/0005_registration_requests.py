"""registration_requests, consents, state-machine constraints and triggers

Revision ID: 0005
Revises: 0004

Literal status / reason sets below must match hamoon.services.states
(enforced by tests/unit/test_states_sql_sync.py).
"""

from collections.abc import Sequence

from migrations._sql import run

revision: str = "0005"
down_revision: str | None = "0004"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

ALL_STATUSES = (
    "awaiting_consent", "submitting", "awaiting_access_confirmation", "awaiting_otp", "verifying",
    "submission_unknown", "withdrawn", "verification_unknown", "needs_review",
    "verified", "failed", "expired", "cancelled",
)
INTERACTIVE = ("awaiting_consent", "submitting", "awaiting_access_confirmation", "awaiting_otp", "verifying")
REVIEW = ("submission_unknown", "verification_unknown", "needs_review")
TERMINAL = ("verified", "failed", "expired", "cancelled")
OPEN = INTERACTIVE + REVIEW + ("withdrawn",)
MOBILE_PRESENT = ("awaiting_access_confirmation", "awaiting_otp", "verifying")
SUBMITTED = (
    "submitting", "awaiting_access_confirmation", "awaiting_otp", "verifying", "submission_unknown",
    "withdrawn", "verification_unknown", "needs_review", "verified", "failed", "expired",
)
HOLD_SUBMISSION_UNKNOWN = (
    "submit_4xx_unclassified", "submit_401", "submit_5xx", "submit_timeout",
    "submit_connection_lost", "submit_stale_inflight",
)
HOLD_NEEDS_REVIEW = (
    "submit_success_without_valid_mobile", "submit_success_invalid_body", "submit_success_status_not_true",
    "verify_unclassified_limit_reached", "abandoned_after_unclassified_rejection",
    "expired_after_unclassified_rejection",
)
HOLD_VERIFICATION_UNKNOWN = (
    "verify_4xx_unclassified", "verify_401", "verify_5xx", "verify_timeout", "verify_connection_lost",
    "verify_success_invalid_body", "verify_status_not_true", "verify_stale_inflight",
)
CLOSE_VERIFIED = ("verify_succeeded",)
CLOSE_FAILED = ("not_sent",)
CLOSE_EXPIRED = ("pending_window_elapsed",)
CLOSE_CANCELLED_PRE_SUBMIT = ("consent_declined", "user_cancelled_before_submit", "consent_inactivity_timeout")
CLOSE_CANCELLED = CLOSE_CANCELLED_PRE_SUBMIT + ("withdrawn_window_elapsed",)
TRANSITIONS = (
    ("awaiting_consent", "submitting"),
    ("awaiting_consent", "cancelled"),
    ("submitting", "awaiting_access_confirmation"),
    ("submitting", "needs_review"),
    ("submitting", "failed"),
    ("submitting", "submission_unknown"),
    ("awaiting_access_confirmation", "awaiting_otp"),
    ("awaiting_access_confirmation", "withdrawn"),
    ("awaiting_access_confirmation", "expired"),
    ("awaiting_otp", "verifying"),
    ("awaiting_otp", "withdrawn"),
    ("awaiting_otp", "expired"),
    ("awaiting_otp", "needs_review"),
    ("verifying", "verified"),
    ("verifying", "awaiting_otp"),
    ("verifying", "needs_review"),
    ("verifying", "verification_unknown"),
    ("withdrawn", "cancelled"),
)


def q(values: tuple[str, ...]) -> str:
    return "(" + ",".join(f"'{v}'" for v in values) + ")"


def _envelope(col: str, length: int) -> str:
    return (
        f"CHECK (CASE WHEN {col} IS NULL THEN true WHEN octet_length({col}) <> {length} THEN false "
        f"ELSE get_byte({col}, 0) = 1 END)"
    )


def _key_version(col: str) -> str:
    return (
        f"integer GENERATED ALWAYS AS (CASE WHEN {col} IS NULL OR octet_length({col}) < 3 THEN NULL "
        f"ELSE get_byte({col}, 1) * 256 + get_byte({col}, 2) END) STORED"
    )


TRANSITION_PAIRS = ",".join(f"('{a}','{b}')" for a, b in TRANSITIONS)


def upgrade() -> None:
    run(
        [
            f"""
            CREATE TABLE hamoon.registration_requests (
              id                       bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
              public_id                uuid NOT NULL DEFAULT gen_random_uuid() UNIQUE,
              user_id                  bigint NOT NULL REFERENCES hamoon.users (id),
              keyno_hmac               bytea NOT NULL CHECK (octet_length(keyno_hmac) = 32),
              keyno_hmac_key_version   smallint NOT NULL CHECK (keyno_hmac_key_version BETWEEN 1 AND 32767),
              keyno_enc                bytea NOT NULL,
              keyno_key_version        {_key_version("keyno_enc")},
              status                   text NOT NULL CHECK (status IN {q(ALL_STATUSES)}),
              hold_reason              text,
              close_reason             text,
              mobile_enc               bytea,
              mobile_key_version       {_key_version("mobile_enc")},
              city_name                text CHECK (char_length(city_name) <= 100),
              usage_type               text CHECK (char_length(usage_type) <= 100),
              verify_call_count        smallint NOT NULL DEFAULT 0 CHECK (verify_call_count >= 0),
              verify_not_sent_count    smallint NOT NULL DEFAULT 0 CHECK (verify_not_sent_count >= 0),
              otp_failed_count         smallint NOT NULL DEFAULT 0 CHECK (otp_failed_count = 0),
              bot_unclassified_verify_rejections smallint NOT NULL DEFAULT 0
                                       CHECK (bot_unclassified_verify_rejections BETWEEN 0 AND 3),
              last_http_status         smallint CHECK (last_http_status BETWEEN 100 AND 599),
              submit_http_timeout_applied interval,
              pending_margin_applied   interval,
              submitted_at             timestamptz,
              server_expires_at        timestamptz,
              inflight_started_at      timestamptz,
              access_confirmed_at      timestamptz,
              verified_at              timestamptz,
              user_withdrew_at         timestamptz,
              closed_at                timestamptz,
              last_activity_at         timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp(),
              status_changed_at        timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp(),
              created_at               timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp(),
              updated_at               timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp(),

              CONSTRAINT ck_req_keyno_enc_shape {_envelope("keyno_enc", 52)},
              CONSTRAINT ck_req_keyno_key_version CHECK (keyno_key_version BETWEEN 1 AND 32767),
              CONSTRAINT ck_req_mobile_enc_shape {_envelope("mobile_enc", 42)},
              CONSTRAINT ck_req_mobile_key_version CHECK (mobile_enc IS NULL OR mobile_key_version BETWEEN 1 AND 32767),
              -- C1: mobile exists exactly while a verify-otp call is still possible
              CONSTRAINT ck_req_c1_mobile CHECK ((mobile_enc IS NOT NULL) = (status IN {q(MOBILE_PRESENT)})),
              -- C3 / C17: submission timing
              CONSTRAINT ck_req_c3_not_submitted CHECK (status <> 'awaiting_consent' OR submitted_at IS NULL),
              CONSTRAINT ck_req_c3_submitted CHECK (status NOT IN {q(SUBMITTED)} OR submitted_at IS NOT NULL),
              CONSTRAINT ck_req_c3_cancelled CHECK (status <> 'cancelled'
                OR (submitted_at IS NULL) = (close_reason IN {q(CLOSE_CANCELLED_PRE_SUBMIT)})),
              CONSTRAINT ck_req_c17_expires CHECK ((submitted_at IS NULL) = (server_expires_at IS NULL)),
              CONSTRAINT ck_req_c17_margin CHECK ((submitted_at IS NULL) = (pending_margin_applied IS NULL)),
              CONSTRAINT ck_req_c17_timeout CHECK ((submitted_at IS NULL) = (submit_http_timeout_applied IS NULL)),
              CONSTRAINT ck_req_c17_window CHECK (submitted_at IS NULL
                OR server_expires_at = submitted_at + interval '72 hours' + pending_margin_applied),
              CONSTRAINT ck_req_c17_margin_range CHECK (pending_margin_applied IS NULL OR pending_margin_applied >= interval '0'),
              CONSTRAINT ck_req_c17_timeout_range CHECK (submit_http_timeout_applied IS NULL
                OR submit_http_timeout_applied > interval '0'),
              -- C6: withdrawal
              CONSTRAINT ck_req_c6_withdrawn CHECK (status <> 'withdrawn' OR user_withdrew_at IS NOT NULL),
              CONSTRAINT ck_req_c6_interactive CHECK (status NOT IN {q(INTERACTIVE)} OR user_withdrew_at IS NULL),
              CONSTRAINT ck_req_c6_cancelled CHECK (status <> 'cancelled'
                OR (user_withdrew_at IS NOT NULL) = (close_reason = 'withdrawn_window_elapsed')),
              -- C7: hold_reason belongs to the status
              CONSTRAINT ck_req_c7_presence CHECK ((hold_reason IS NOT NULL) = (status IN {q(REVIEW)})),
              CONSTRAINT ck_req_c7_su CHECK (status <> 'submission_unknown' OR hold_reason IN {q(HOLD_SUBMISSION_UNKNOWN)}),
              CONSTRAINT ck_req_c7_nr CHECK (status <> 'needs_review' OR hold_reason IN {q(HOLD_NEEDS_REVIEW)}),
              CONSTRAINT ck_req_c7_vu CHECK (status <> 'verification_unknown' OR hold_reason IN {q(HOLD_VERIFICATION_UNKNOWN)}),
              -- C11: closing (independent comparisons; NULL-safe pairing)
              CONSTRAINT ck_req_c11a CHECK (status NOT IN {q(TERMINAL)} OR closed_at IS NOT NULL),
              CONSTRAINT ck_req_c11b CHECK (status IN {q(TERMINAL)} OR closed_at IS NULL),
              CONSTRAINT ck_req_c11c CHECK (status NOT IN {q(TERMINAL)} OR close_reason IS NOT NULL),
              CONSTRAINT ck_req_c11d CHECK (status IN {q(TERMINAL)} OR close_reason IS NULL),
              CONSTRAINT ck_req_c11e CHECK (status <> 'verified' OR close_reason IN {q(CLOSE_VERIFIED)}),
              CONSTRAINT ck_req_c11f CHECK (status <> 'failed' OR close_reason IN {q(CLOSE_FAILED)}),
              CONSTRAINT ck_req_c11g CHECK (status <> 'expired' OR close_reason IN {q(CLOSE_EXPIRED)}),
              CONSTRAINT ck_req_c11h CHECK (status <> 'cancelled' OR close_reason IN {q(CLOSE_CANCELLED)}),
              CONSTRAINT ck_req_c11i CHECK (closed_at IS NULL OR closed_at >= created_at),
              -- C12: in-flight marker
              CONSTRAINT ck_req_c12_inflight CHECK ((inflight_started_at IS NOT NULL) = (status IN ('submitting','verifying'))),
              -- C13: counters
              CONSTRAINT ck_req_c13_k CHECK (bot_unclassified_verify_rejections < 3 OR status = 'needs_review'),
              CONSTRAINT ck_req_c13_not_sent CHECK (verify_not_sent_count <= verify_call_count),
              CONSTRAINT ck_req_c13_sum CHECK (verify_call_count >=
                otp_failed_count + bot_unclassified_verify_rejections + verify_not_sent_count),
              CONSTRAINT ck_req_verified_at CHECK ((verified_at IS NOT NULL) = (status = 'verified'))
            )
            """,
            # U1: one open request per subscription number; U2: one interactive request per user.
            f"CREATE UNIQUE INDEX uq_req_u1_keyno_open ON hamoon.registration_requests (keyno_hmac) WHERE status IN {q(OPEN)}",
            f"CREATE UNIQUE INDEX uq_req_u2_user_interactive ON hamoon.registration_requests (user_id) WHERE status IN {q(INTERACTIVE)}",
            "CREATE INDEX ix_req_user_created ON hamoon.registration_requests (user_id, created_at DESC)",
            "CREATE INDEX ix_req_keyno_created ON hamoon.registration_requests (keyno_hmac, created_at DESC)",
            """CREATE INDEX ix_req_expiry ON hamoon.registration_requests (server_expires_at)
               WHERE status IN ('awaiting_access_confirmation','awaiting_otp','withdrawn')""",
            "CREATE INDEX ix_req_consent_wait ON hamoon.registration_requests (last_activity_at) WHERE status = 'awaiting_consent'",
            "CREATE INDEX ix_req_inflight ON hamoon.registration_requests (inflight_started_at) WHERE status IN ('submitting','verifying')",
            f"CREATE INDEX ix_req_review_queue ON hamoon.registration_requests (status, status_changed_at) WHERE status IN {q(REVIEW)}",
            "CREATE INDEX ix_req_mobile_key_version ON hamoon.registration_requests (mobile_key_version) WHERE mobile_enc IS NOT NULL",
            # --- consents ---
            """
            CREATE TABLE hamoon.consents (
              id              bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
              user_id         bigint NOT NULL REFERENCES hamoon.users (id),
              consent_text_id bigint NOT NULL,
              kind            text NOT NULL CHECK (kind = 'registration'),
              request_id      bigint REFERENCES hamoon.registration_requests (id),
              decision        text NOT NULL CHECK (decision IN ('accepted','declined')),
              decided_at      timestamptz NOT NULL,
              recorded_at     timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp(),
              CONSTRAINT fk_consents_text_kind FOREIGN KEY (consent_text_id, kind)
                REFERENCES hamoon.consent_texts (id, kind),
              CONSTRAINT ck_consents_accept_bound CHECK ((decision = 'accepted') = (request_id IS NOT NULL)),
              CONSTRAINT ck_consents_time CHECK (decided_at <= recorded_at)
            )
            """,
            "CREATE UNIQUE INDEX uq_consents_one_accept ON hamoon.consents (request_id) WHERE decision = 'accepted'",
            "CREATE INDEX ix_consents_user ON hamoon.consents (user_id, recorded_at)",
            """
            CREATE FUNCTION hamoon.consents_guard() RETURNS trigger
            LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
            BEGIN
              IF NEW.request_id IS NOT NULL AND NOT EXISTS (
                   SELECT 1 FROM hamoon.registration_requests r
                    WHERE r.id = NEW.request_id AND r.user_id = NEW.user_id) THEN
                RAISE EXCEPTION USING ERRCODE = 'check_violation', MESSAGE = 'consent user/request mismatch';
              END IF;
              RETURN NEW;
            END $$
            """,
            "REVOKE ALL ON FUNCTION hamoon.consents_guard() FROM PUBLIC",
            """CREATE TRIGGER a10_consents_guard BEFORE INSERT ON hamoon.consents
               FOR EACH ROW EXECUTE FUNCTION hamoon.consents_guard()""",
            """CREATE TRIGGER a00_consents_immutable BEFORE UPDATE OR DELETE ON hamoon.consents
               FOR EACH ROW EXECUTE FUNCTION hamoon.forbid_modification()""",
            """CREATE TRIGGER a00_consents_no_truncate BEFORE TRUNCATE ON hamoon.consents
               FOR EACH STATEMENT EXECUTE FUNCTION hamoon.forbid_modification()""",
            # --- C14 transitions, immutability, K, C5 ---
            f"""
            CREATE FUNCTION hamoon.registration_requests_guard() RETURNS trigger
            LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
            BEGIN
              IF TG_OP = 'INSERT' THEN
                IF NEW.status <> 'awaiting_consent' THEN
                  RAISE EXCEPTION USING ERRCODE = 'check_violation', MESSAGE = 'requests start in awaiting_consent';
                END IF;
                IF NEW.verify_call_count <> 0 OR NEW.verify_not_sent_count <> 0
                   OR NEW.bot_unclassified_verify_rejections <> 0 THEN
                  RAISE EXCEPTION USING ERRCODE = 'check_violation', MESSAGE = 'counters start at zero';
                END IF;
                RETURN NEW;
              END IF;

              IF (NEW.id, NEW.public_id, NEW.user_id, NEW.keyno_hmac, NEW.keyno_hmac_key_version,
                  NEW.keyno_enc, NEW.created_at)
                 IS DISTINCT FROM (OLD.id, OLD.public_id, OLD.user_id, OLD.keyno_hmac,
                  OLD.keyno_hmac_key_version, OLD.keyno_enc, OLD.created_at) THEN
                RAISE EXCEPTION USING ERRCODE = 'check_violation', MESSAGE = 'immutable request columns changed';
              END IF;
              IF OLD.submitted_at IS NOT NULL AND NEW.submitted_at IS DISTINCT FROM OLD.submitted_at THEN
                RAISE EXCEPTION USING ERRCODE = 'check_violation', MESSAGE = 'submitted_at is immutable once set';
              END IF;
              IF OLD.status IN {q(TERMINAL)} THEN
                RAISE EXCEPTION USING ERRCODE = 'check_violation', MESSAGE = 'terminal requests are immutable';
              END IF;

              IF NEW.status IS DISTINCT FROM OLD.status THEN
                IF (OLD.status, NEW.status) NOT IN ({TRANSITION_PAIRS}) THEN
                  RAISE EXCEPTION USING ERRCODE = 'check_violation',
                    MESSAGE = pg_catalog.format('transition %s -> %s not allowed', OLD.status, NEW.status);
                END IF;
                IF OLD.status = 'awaiting_consent' AND NEW.status = 'submitting' AND NOT EXISTS (
                     SELECT 1 FROM hamoon.consents c
                      WHERE c.request_id = NEW.id AND c.decision = 'accepted') THEN
                  RAISE EXCEPTION USING ERRCODE = 'check_violation', MESSAGE = 'submit requires accepted consent (C5)';
                END IF;
                NEW.status_changed_at := pg_catalog.clock_timestamp();
              ELSIF NEW.status IN {q(REVIEW)} THEN
                -- In review states only the withdrawal intent and activity time may change.
                IF (NEW.hold_reason, NEW.verify_call_count, NEW.bot_unclassified_verify_rejections,
                    NEW.verify_not_sent_count, NEW.mobile_enc, NEW.city_name, NEW.usage_type)
                   IS DISTINCT FROM (OLD.hold_reason, OLD.verify_call_count,
                    OLD.bot_unclassified_verify_rejections, OLD.verify_not_sent_count, OLD.mobile_enc,
                    OLD.city_name, OLD.usage_type)
                   OR (OLD.user_withdrew_at IS NOT NULL AND NEW.user_withdrew_at IS DISTINCT FROM OLD.user_withdrew_at) THEN
                  RAISE EXCEPTION USING ERRCODE = 'check_violation', MESSAGE = 'review requests are frozen';
                END IF;
              END IF;

              -- verify_call_count: +1 exactly on awaiting_otp -> verifying, never otherwise
              IF NEW.verify_call_count <> OLD.verify_call_count + (CASE
                   WHEN OLD.status = 'awaiting_otp' AND NEW.status = 'verifying' THEN 1 ELSE 0 END) THEN
                RAISE EXCEPTION USING ERRCODE = 'check_violation', MESSAGE = 'verify_call_count must track verify attempts';
              END IF;
              -- K: unclassified rejections +1 only when leaving verifying; reaching 3 forces needs_review
              IF NEW.bot_unclassified_verify_rejections <> OLD.bot_unclassified_verify_rejections THEN
                IF OLD.status <> 'verifying'
                   OR NEW.bot_unclassified_verify_rejections <> OLD.bot_unclassified_verify_rejections + 1 THEN
                  RAISE EXCEPTION USING ERRCODE = 'check_violation', MESSAGE = 'K counter may only grow by 1 from verifying';
                END IF;
                IF NEW.bot_unclassified_verify_rejections = 3 AND NOT (NEW.status = 'needs_review'
                   AND NEW.hold_reason = 'verify_unclassified_limit_reached') THEN
                  RAISE EXCEPTION USING ERRCODE = 'check_violation', MESSAGE = 'K=3 requires needs_review';
                END IF;
              END IF;
              IF NEW.verify_not_sent_count <> OLD.verify_not_sent_count
                 AND NOT (OLD.status = 'verifying' AND NEW.status = 'awaiting_otp'
                          AND NEW.verify_not_sent_count = OLD.verify_not_sent_count + 1) THEN
                RAISE EXCEPTION USING ERRCODE = 'check_violation', MESSAGE = 'not-sent counter misuse';
              END IF;
              RETURN NEW;
            END $$
            """,
            "REVOKE ALL ON FUNCTION hamoon.registration_requests_guard() FROM PUBLIC",
            """CREATE TRIGGER a10_requests_guard BEFORE INSERT OR UPDATE ON hamoon.registration_requests
               FOR EACH ROW EXECUTE FUNCTION hamoon.registration_requests_guard()""",
            """CREATE TRIGGER a90_requests_touch BEFORE UPDATE ON hamoon.registration_requests
               FOR EACH ROW EXECUTE FUNCTION hamoon.touch_updated_at()""",
            """CREATE TRIGGER a00_requests_no_delete BEFORE DELETE ON hamoon.registration_requests
               FOR EACH ROW EXECUTE FUNCTION hamoon.forbid_modification()""",
            """CREATE TRIGGER a00_requests_no_truncate BEFORE TRUNCATE ON hamoon.registration_requests
               FOR EACH STATEMENT EXECUTE FUNCTION hamoon.forbid_modification()""",
            # Every creation / status change must be audited in the same transaction.
            """
            CREATE FUNCTION hamoon.requests_require_audit() RETURNS trigger
            LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
            BEGIN
              IF TG_OP = 'INSERT' THEN
                IF NOT EXISTS (SELECT 1 FROM hamoon.audit_events a
                                WHERE a.request_id = NEW.id AND a.tx_id = pg_catalog.pg_current_xact_id()
                                  AND a.event_type = 'registration.created') THEN
                  RAISE EXCEPTION USING ERRCODE = 'integrity_constraint_violation',
                    MESSAGE = 'request created without audit event';
                END IF;
              ELSIF NEW.status IS DISTINCT FROM OLD.status THEN
                IF NOT EXISTS (SELECT 1 FROM hamoon.audit_events a
                                WHERE a.request_id = NEW.id AND a.tx_id = pg_catalog.pg_current_xact_id()
                                  AND a.event_type = 'registration.status_changed'
                                  AND a.metadata ->> 'from_status' = OLD.status
                                  AND a.metadata ->> 'to_status' = NEW.status) THEN
                  RAISE EXCEPTION USING ERRCODE = 'integrity_constraint_violation',
                    MESSAGE = pg_catalog.format('status change %s -> %s without audit event', OLD.status, NEW.status);
                END IF;
              END IF;
              RETURN NULL;
            END $$
            """,
            "REVOKE ALL ON FUNCTION hamoon.requests_require_audit() FROM PUBLIC",
            """CREATE CONSTRAINT TRIGGER z95_requests_require_audit
               AFTER INSERT OR UPDATE ON hamoon.registration_requests
               DEFERRABLE INITIALLY DEFERRED
               FOR EACH ROW EXECUTE FUNCTION hamoon.requests_require_audit()""",
            # --- session <-> request consistency (both directions, at commit) ---
            """ALTER TABLE hamoon.user_sessions ADD CONSTRAINT fk_sessions_request
               FOREIGN KEY (active_request_id) REFERENCES hamoon.registration_requests (id)""",
            """
            CREATE FUNCTION hamoon.check_session_pair(p_user_id bigint) RETURNS void
            LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
            DECLARE
              s record;
              r record;
            BEGIN
              SELECT state, active_request_id INTO s FROM hamoon.user_sessions WHERE user_id = p_user_id;
              -- every request waiting for this user must be the session's active request
              FOR r IN SELECT id, status FROM hamoon.registration_requests
                        WHERE user_id = p_user_id
                          AND status IN ('awaiting_access_confirmation','awaiting_otp','verifying') LOOP
                IF s IS NULL OR s.active_request_id IS DISTINCT FROM r.id
                   OR (r.status = 'awaiting_access_confirmation' AND s.state <> 'awaiting_access_confirmation')
                   OR (r.status IN ('awaiting_otp','verifying') AND s.state <> 'awaiting_otp') THEN
                  RAISE EXCEPTION USING ERRCODE = 'integrity_constraint_violation',
                    MESSAGE = pg_catalog.format('session/request mismatch for request %s', r.id);
                END IF;
              END LOOP;
              IF s.active_request_id IS NOT NULL AND NOT EXISTS (
                   SELECT 1 FROM hamoon.registration_requests
                    WHERE id = s.active_request_id AND user_id = p_user_id
                      AND status IN ('awaiting_access_confirmation','awaiting_otp','verifying')) THEN
                RAISE EXCEPTION USING ERRCODE = 'integrity_constraint_violation',
                  MESSAGE = 'session points to a request that is not waiting for the user';
              END IF;
            END $$
            """,
            "REVOKE ALL ON FUNCTION hamoon.check_session_pair(bigint) FROM PUBLIC",
            """
            CREATE FUNCTION hamoon.trg_session_pair_from_request() RETURNS trigger
            LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
            BEGIN
              PERFORM hamoon.check_session_pair(NEW.user_id);
              RETURN NULL;
            END $$
            """,
            """
            CREATE FUNCTION hamoon.trg_session_pair_from_session() RETURNS trigger
            LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
            BEGIN
              PERFORM hamoon.check_session_pair(NEW.user_id);
              RETURN NULL;
            END $$
            """,
            "REVOKE ALL ON FUNCTION hamoon.trg_session_pair_from_request() FROM PUBLIC",
            "REVOKE ALL ON FUNCTION hamoon.trg_session_pair_from_session() FROM PUBLIC",
            # check_session_pair is called from INVOKER triggers -> the runtime role needs EXECUTE
            # (calling it directly only performs a read-only check).
            "GRANT EXECUTE ON FUNCTION hamoon.check_session_pair(bigint) TO hamoon_runtime",
            """CREATE CONSTRAINT TRIGGER z90_requests_session_pair
               AFTER INSERT OR UPDATE OF status ON hamoon.registration_requests
               DEFERRABLE INITIALLY DEFERRED
               FOR EACH ROW EXECUTE FUNCTION hamoon.trg_session_pair_from_request()""",
            """CREATE CONSTRAINT TRIGGER z90_sessions_session_pair
               AFTER INSERT OR UPDATE ON hamoon.user_sessions
               DEFERRABLE INITIALLY DEFERRED
               FOR EACH ROW EXECUTE FUNCTION hamoon.trg_session_pair_from_session()""",
            # --- privileges ---
            "GRANT SELECT, INSERT ON hamoon.registration_requests, hamoon.consents TO hamoon_runtime",
            """GRANT UPDATE (status, hold_reason, close_reason, mobile_enc, city_name, usage_type,
                     verify_call_count, verify_not_sent_count, bot_unclassified_verify_rejections,
                     last_http_status, submit_http_timeout_applied, pending_margin_applied, submitted_at,
                     server_expires_at, inflight_started_at, access_confirmed_at, verified_at,
                     user_withdrew_at, closed_at, last_activity_at)
               ON hamoon.registration_requests TO hamoon_runtime""",
        ]
    )


def downgrade() -> None:
    run(
        [
            "DROP TRIGGER z90_sessions_session_pair ON hamoon.user_sessions",
            "ALTER TABLE hamoon.user_sessions DROP CONSTRAINT fk_sessions_request",
            "DROP TABLE hamoon.consents",
            "DROP TABLE hamoon.registration_requests",
            "DROP FUNCTION hamoon.trg_session_pair_from_session()",
            "DROP FUNCTION hamoon.trg_session_pair_from_request()",
            "DROP FUNCTION hamoon.check_session_pair(bigint)",
            "DROP FUNCTION hamoon.requests_require_audit()",
            "DROP FUNCTION hamoon.registration_requests_guard()",
            "DROP FUNCTION hamoon.consents_guard()",
        ]
    )
