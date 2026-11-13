"""subscriptions (+ C15: verified request <=> subscription, C16: no new request for an owned keyno)

Revision ID: 0006
Revises: 0005
"""

from collections.abc import Sequence

from migrations._sql import run

revision: str = "0006"
down_revision: str | None = "0005"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    run(
        [
            """
            CREATE TABLE hamoon.subscriptions (
              id                     bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
              public_id              uuid NOT NULL DEFAULT gen_random_uuid() UNIQUE,
              keyno_hmac             bytea NOT NULL UNIQUE CHECK (octet_length(keyno_hmac) = 32),
              keyno_hmac_key_version smallint NOT NULL CHECK (keyno_hmac_key_version BETWEEN 1 AND 32767),
              keyno_enc              bytea NOT NULL,
              keyno_key_version      integer GENERATED ALWAYS AS (CASE WHEN keyno_enc IS NULL OR octet_length(keyno_enc) < 3
                                       THEN NULL ELSE get_byte(keyno_enc, 1) * 256 + get_byte(keyno_enc, 2) END) STORED,
              owner_user_id          bigint NOT NULL REFERENCES hamoon.users (id),
              origin_request_id      bigint NOT NULL UNIQUE REFERENCES hamoon.registration_requests (id),
              karvar_state           text NOT NULL DEFAULT 'activated' CHECK (karvar_state = 'activated'),
              karvar_state_source    text NOT NULL DEFAULT 'verify_otp_response'
                                       CHECK (karvar_state_source = 'verify_otp_response'),
              karvar_state_at        timestamptz NOT NULL,
              ownership_basis        text NOT NULL DEFAULT 'otp_verified_by_bot'
                                       CHECK (ownership_basis = 'otp_verified_by_bot'),
              listing_state          text NOT NULL DEFAULT 'listed'
                                       CHECK (listing_state IN ('listed','hidden_by_user','hidden_by_admin')),
              listing_changed_at     timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp(),
              city_name              text CHECK (char_length(city_name) <= 100),
              usage_type             text CHECK (char_length(usage_type) <= 100),
              created_at             timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp(),
              updated_at             timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp(),
              CONSTRAINT ck_sub_keyno_enc_shape CHECK (CASE WHEN keyno_enc IS NULL THEN true
                WHEN octet_length(keyno_enc) <> 52 THEN false ELSE get_byte(keyno_enc, 0) = 1 END),
              CONSTRAINT ck_sub_keyno_key_version CHECK (keyno_key_version BETWEEN 1 AND 32767)
            )
            """,
            "CREATE INDEX ix_sub_owner ON hamoon.subscriptions (owner_user_id, listing_state)",
            # Only listing columns may ever change; the Karvar-side state is immutable.
            """
            CREATE FUNCTION hamoon.subscriptions_guard() RETURNS trigger
            LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
            DECLARE
              r record;
            BEGIN
              IF TG_OP = 'INSERT' THEN
                SELECT user_id, status, keyno_hmac INTO r
                  FROM hamoon.registration_requests WHERE id = NEW.origin_request_id;
                IF NOT FOUND OR r.status <> 'verified' OR r.user_id <> NEW.owner_user_id
                   OR r.keyno_hmac <> NEW.keyno_hmac THEN
                  RAISE EXCEPTION USING ERRCODE = 'check_violation',
                    MESSAGE = 'subscription must come from the same user''s verified request';
                END IF;
                RETURN NEW;
              END IF;
              IF (NEW.id, NEW.public_id, NEW.keyno_hmac, NEW.keyno_hmac_key_version, NEW.keyno_enc,
                  NEW.owner_user_id, NEW.origin_request_id, NEW.karvar_state, NEW.karvar_state_source,
                  NEW.karvar_state_at, NEW.ownership_basis, NEW.created_at)
                 IS DISTINCT FROM (OLD.id, OLD.public_id, OLD.keyno_hmac, OLD.keyno_hmac_key_version,
                  OLD.keyno_enc, OLD.owner_user_id, OLD.origin_request_id, OLD.karvar_state,
                  OLD.karvar_state_source, OLD.karvar_state_at, OLD.ownership_basis, OLD.created_at) THEN
                RAISE EXCEPTION USING ERRCODE = 'check_violation', MESSAGE = 'immutable subscription columns changed';
              END IF;
              RETURN NEW;
            END $$
            """,
            "REVOKE ALL ON FUNCTION hamoon.subscriptions_guard() FROM PUBLIC",
            """CREATE TRIGGER a10_subscriptions_guard BEFORE INSERT OR UPDATE ON hamoon.subscriptions
               FOR EACH ROW EXECUTE FUNCTION hamoon.subscriptions_guard()""",
            """CREATE TRIGGER a90_subscriptions_touch BEFORE UPDATE ON hamoon.subscriptions
               FOR EACH ROW EXECUTE FUNCTION hamoon.touch_updated_at()""",
            """CREATE TRIGGER a00_subscriptions_no_delete BEFORE DELETE ON hamoon.subscriptions
               FOR EACH ROW EXECUTE FUNCTION hamoon.forbid_modification()""",
            """CREATE TRIGGER a00_subscriptions_no_truncate BEFORE TRUNCATE ON hamoon.subscriptions
               FOR EACH STATEMENT EXECUTE FUNCTION hamoon.forbid_modification()""",
            # C16: an owned subscription number can never start a new request.
            """
            CREATE FUNCTION hamoon.requests_no_owned_keyno() RETURNS trigger
            LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
            BEGIN
              IF EXISTS (SELECT 1 FROM hamoon.subscriptions s WHERE s.keyno_hmac = NEW.keyno_hmac) THEN
                RAISE EXCEPTION USING ERRCODE = 'unique_violation', MESSAGE = 'subscription already registered (C16)';
              END IF;
              RETURN NEW;
            END $$
            """,
            "REVOKE ALL ON FUNCTION hamoon.requests_no_owned_keyno() FROM PUBLIC",
            """CREATE TRIGGER a20_requests_no_owned_keyno BEFORE INSERT ON hamoon.registration_requests
               FOR EACH ROW EXECUTE FUNCTION hamoon.requests_no_owned_keyno()""",
            # C15: a verified request has its subscription by commit time.
            """
            CREATE FUNCTION hamoon.requests_verified_has_subscription() RETURNS trigger
            LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
            BEGIN
              IF NEW.status = 'verified' AND NOT EXISTS (
                   SELECT 1 FROM hamoon.subscriptions s WHERE s.origin_request_id = NEW.id) THEN
                RAISE EXCEPTION USING ERRCODE = 'integrity_constraint_violation',
                  MESSAGE = 'verified request without subscription (C15)';
              END IF;
              RETURN NULL;
            END $$
            """,
            "REVOKE ALL ON FUNCTION hamoon.requests_verified_has_subscription() FROM PUBLIC",
            """CREATE CONSTRAINT TRIGGER z90_requests_c15 AFTER UPDATE OF status ON hamoon.registration_requests
               DEFERRABLE INITIALLY DEFERRED
               FOR EACH ROW EXECUTE FUNCTION hamoon.requests_verified_has_subscription()""",
            "GRANT SELECT, INSERT ON hamoon.subscriptions TO hamoon_runtime",
            "GRANT UPDATE (listing_state, listing_changed_at) ON hamoon.subscriptions TO hamoon_runtime",
        ]
    )


def downgrade() -> None:
    run(
        [
            "DROP TRIGGER z90_requests_c15 ON hamoon.registration_requests",
            "DROP TRIGGER a20_requests_no_owned_keyno ON hamoon.registration_requests",
            "DROP TABLE hamoon.subscriptions",
            "DROP FUNCTION hamoon.requests_verified_has_subscription()",
            "DROP FUNCTION hamoon.requests_no_owned_keyno()",
            "DROP FUNCTION hamoon.subscriptions_guard()",
        ]
    )
