"""review_cases: one case per request in a review state (bidirectional invariant)

Revision ID: 0007
Revises: 0006

v1: review states have no exit, so cases never close (no closed_* columns yet).
"""

from collections.abc import Sequence

from migrations._sql import run

revision: str = "0007"
down_revision: str | None = "0006"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    run(
        [
            """
            CREATE TABLE hamoon.review_cases (
              request_id         bigint PRIMARY KEY REFERENCES hamoon.registration_requests (id),
              opened_at          timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp(),
              opened_status      text NOT NULL CHECK (opened_status IN ('submission_unknown','verification_unknown','needs_review')),
              opened_hold_reason text NOT NULL,
              tx_id              xid8 NOT NULL DEFAULT pg_catalog.pg_current_xact_id()
            )
            """,
            "CREATE INDEX ix_review_cases_opened ON hamoon.review_cases (opened_at)",
            """
            CREATE FUNCTION hamoon.review_cases_before_insert() RETURNS trigger
            LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
            DECLARE
              r record;
            BEGIN
              -- lock order: request (1) before case (2)
              SELECT status, hold_reason INTO r FROM hamoon.registration_requests
               WHERE id = NEW.request_id FOR UPDATE;
              IF NOT FOUND THEN
                RAISE EXCEPTION USING ERRCODE = 'foreign_key_violation', MESSAGE = 'request not found';
              END IF;
              IF r.status IS DISTINCT FROM NEW.opened_status OR r.hold_reason IS DISTINCT FROM NEW.opened_hold_reason THEN
                RAISE EXCEPTION USING ERRCODE = 'check_violation', MESSAGE = 'case must match the request review state';
              END IF;
              NEW.tx_id := pg_catalog.pg_current_xact_id();
              RETURN NEW;
            END $$
            """,
            "REVOKE ALL ON FUNCTION hamoon.review_cases_before_insert() FROM PUBLIC",
            """CREATE TRIGGER a10_review_cases_before_insert BEFORE INSERT ON hamoon.review_cases
               FOR EACH ROW EXECUTE FUNCTION hamoon.review_cases_before_insert()""",
            """CREATE TRIGGER a00_review_cases_immutable BEFORE UPDATE OR DELETE ON hamoon.review_cases
               FOR EACH ROW EXECUTE FUNCTION hamoon.forbid_modification()""",
            """CREATE TRIGGER a00_review_cases_no_truncate BEFORE TRUNCATE ON hamoon.review_cases
               FOR EACH STATEMENT EXECUTE FUNCTION hamoon.forbid_modification()""",
            # Pair check + mandatory audit event, evaluated at commit from both sides.
            """
            CREATE FUNCTION hamoon.check_review_pair(p_request_id bigint) RETURNS void
            LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
            DECLARE
              v_in_review boolean;
              v_case record;
            BEGIN
              SELECT COALESCE(status IN ('submission_unknown','verification_unknown','needs_review'), false)
                INTO v_in_review FROM hamoon.registration_requests WHERE id = p_request_id;
              SELECT request_id, tx_id INTO v_case FROM hamoon.review_cases WHERE request_id = p_request_id;
              IF COALESCE(v_in_review, false) <> (v_case.request_id IS NOT NULL) THEN
                RAISE EXCEPTION USING ERRCODE = 'integrity_constraint_violation',
                  MESSAGE = pg_catalog.format('review pair inconsistent for request %s', p_request_id);
              END IF;
              IF v_case.request_id IS NOT NULL AND v_case.tx_id = pg_catalog.pg_current_xact_id()
                 AND NOT EXISTS (SELECT 1 FROM hamoon.audit_events a
                                  WHERE a.request_id = p_request_id AND a.tx_id = v_case.tx_id
                                    AND a.event_type = 'review.case_opened') THEN
                RAISE EXCEPTION USING ERRCODE = 'integrity_constraint_violation',
                  MESSAGE = 'review case opened without audit event';
              END IF;
            END $$
            """,
            "REVOKE ALL ON FUNCTION hamoon.check_review_pair(bigint) FROM PUBLIC",
            "GRANT EXECUTE ON FUNCTION hamoon.check_review_pair(bigint) TO hamoon_runtime",
            """
            CREATE FUNCTION hamoon.trg_review_pair_from_request() RETURNS trigger
            LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
            BEGIN
              PERFORM hamoon.check_review_pair(NEW.id);
              RETURN NULL;
            END $$
            """,
            """
            CREATE FUNCTION hamoon.trg_review_pair_from_case() RETURNS trigger
            LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
            BEGIN
              PERFORM hamoon.check_review_pair(NEW.request_id);
              RETURN NULL;
            END $$
            """,
            "REVOKE ALL ON FUNCTION hamoon.trg_review_pair_from_request() FROM PUBLIC",
            "REVOKE ALL ON FUNCTION hamoon.trg_review_pair_from_case() FROM PUBLIC",
            """CREATE CONSTRAINT TRIGGER z90_requests_review_pair
               AFTER INSERT OR UPDATE OF status ON hamoon.registration_requests
               DEFERRABLE INITIALLY DEFERRED
               FOR EACH ROW EXECUTE FUNCTION hamoon.trg_review_pair_from_request()""",
            """CREATE CONSTRAINT TRIGGER z90_cases_review_pair
               AFTER INSERT ON hamoon.review_cases
               DEFERRABLE INITIALLY DEFERRED
               FOR EACH ROW EXECUTE FUNCTION hamoon.trg_review_pair_from_case()""",
            "GRANT SELECT, INSERT ON hamoon.review_cases TO hamoon_runtime",
        ]
    )


def downgrade() -> None:
    run(
        [
            "DROP TRIGGER z90_requests_review_pair ON hamoon.registration_requests",
            "DROP TABLE hamoon.review_cases",
            "DROP FUNCTION hamoon.trg_review_pair_from_case()",
            "DROP FUNCTION hamoon.trg_review_pair_from_request()",
            "DROP FUNCTION hamoon.check_review_pair(bigint)",
            "DROP FUNCTION hamoon.review_cases_before_insert()",
        ]
    )
