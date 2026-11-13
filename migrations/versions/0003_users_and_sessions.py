"""users and user_sessions

Revision ID: 0003
Revises: 0002
"""

from collections.abc import Sequence

from migrations._sql import run

revision: str = "0003"
down_revision: str | None = "0002"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    run(
        [
            """
            CREATE TABLE hamoon.users (
              id            bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
              telegram_id   bigint UNIQUE CHECK (telegram_id > 0),
              first_name    text CHECK (char_length(first_name) <= 256),
              last_name     text CHECK (char_length(last_name) <= 256),
              username      text CHECK (username ~ '^[A-Za-z0-9_]{1,64}$'),
              language_code text CHECK (char_length(language_code) <= 16),
              status        text NOT NULL DEFAULT 'active' CHECK (status IN ('active','blocked','erased')),
              erased_at     timestamptz,
              start_count   integer NOT NULL DEFAULT 0 CHECK (start_count >= 0),
              first_seen_at timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp(),
              last_seen_at  timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp(),
              created_at    timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp(),
              updated_at    timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp(),
              CONSTRAINT ck_users_erased_at CHECK ((status = 'erased') = (erased_at IS NOT NULL)),
              CONSTRAINT ck_users_erased_tg CHECK ((status = 'erased') = (telegram_id IS NULL)),
              CONSTRAINT ck_users_erased_profile CHECK (status <> 'erased' OR (first_name IS NULL
                AND last_name IS NULL AND username IS NULL AND language_code IS NULL))
            )
            """,
            "CREATE INDEX ix_users_username ON hamoon.users (lower(username)) WHERE username IS NOT NULL",
            "CREATE INDEX ix_users_last_seen_at ON hamoon.users (last_seen_at)",
            """CREATE TRIGGER a90_users_touch BEFORE UPDATE ON hamoon.users
               FOR EACH ROW EXECUTE FUNCTION hamoon.touch_updated_at()""",
            """CREATE TRIGGER a00_users_no_delete BEFORE DELETE ON hamoon.users
               FOR EACH ROW EXECUTE FUNCTION hamoon.forbid_modification()""",
            """
            CREATE TABLE hamoon.user_sessions (
              user_id             bigint PRIMARY KEY REFERENCES hamoon.users (id),
              state               text NOT NULL DEFAULT 'idle' CHECK (state IN
                                    ('idle','awaiting_consent','awaiting_keyno',
                                     'awaiting_access_confirmation','awaiting_otp')),
              active_request_id   bigint,
              consent_text_id     bigint REFERENCES hamoon.consent_texts (id),
              consent_accepted_at timestamptz,
              created_at          timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp(),
              updated_at          timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp(),
              CONSTRAINT ck_sessions_request CHECK ((active_request_id IS NOT NULL)
                = (state IN ('awaiting_access_confirmation','awaiting_otp'))),
              CONSTRAINT ck_sessions_consent_pair CHECK ((consent_text_id IS NULL) = (consent_accepted_at IS NULL)),
              CONSTRAINT ck_sessions_keyno_needs_consent CHECK (state <> 'awaiting_keyno' OR consent_text_id IS NOT NULL)
            )
            """,
            """CREATE TRIGGER a90_sessions_touch BEFORE UPDATE ON hamoon.user_sessions
               FOR EACH ROW EXECUTE FUNCTION hamoon.touch_updated_at()""",
            "GRANT SELECT, INSERT ON hamoon.users, hamoon.user_sessions TO hamoon_runtime",
            """GRANT UPDATE (first_name, last_name, username, language_code, start_count, last_seen_at)
               ON hamoon.users TO hamoon_runtime""",
            """GRANT UPDATE (state, active_request_id, consent_text_id, consent_accepted_at)
               ON hamoon.user_sessions TO hamoon_runtime""",
        ]
    )


def downgrade() -> None:
    run(["DROP TABLE hamoon.user_sessions", "DROP TABLE hamoon.users"])
