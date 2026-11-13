"""schema hamoon, runtime role and shared helper functions

Revision ID: 0001
Revises:
Create Date: 2026-11-12

Test-phase scope: objects are owned by the migrating role. A NOLOGIN
``hamoon_runtime`` role collects the privileges the bot needs, so a future
non-superuser login role only has to be granted membership (Revision 7).
"""

from collections.abc import Sequence

from migrations._sql import run

revision: str = "0001"
down_revision: str | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    run(
        [
            """
            DO $$
            BEGIN
              IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'hamoon_runtime') THEN
                CREATE ROLE hamoon_runtime NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
              END IF;
            END $$
            """,
            "CREATE SCHEMA hamoon",
            "REVOKE ALL ON SCHEMA hamoon FROM PUBLIC",
            "GRANT USAGE ON SCHEMA hamoon TO hamoon_runtime",
            "REVOKE CREATE ON SCHEMA public FROM PUBLIC",
            # Generic guard used by append-only tables.
            """
            CREATE FUNCTION hamoon.forbid_modification() RETURNS trigger
            LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
            BEGIN
              RAISE EXCEPTION USING ERRCODE = 'insufficient_privilege',
                MESSAGE = pg_catalog.format('%s on %I.%I is forbidden', TG_OP, TG_TABLE_SCHEMA, TG_TABLE_NAME);
            END $$
            """,
            "REVOKE ALL ON FUNCTION hamoon.forbid_modification() FROM PUBLIC",
            # Maintains updated_at.
            """
            CREATE FUNCTION hamoon.touch_updated_at() RETURNS trigger
            LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
            BEGIN
              NEW.updated_at := pg_catalog.clock_timestamp();
              RETURN NEW;
            END $$
            """,
            "REVOKE ALL ON FUNCTION hamoon.touch_updated_at() FROM PUBLIC",
        ]
    )


def downgrade() -> None:
    run(
        [
            "DROP FUNCTION hamoon.touch_updated_at()",
            "DROP FUNCTION hamoon.forbid_modification()",
            "DROP SCHEMA hamoon",  # no CASCADE: fails loudly if anything is left
            "GRANT CREATE ON SCHEMA public TO PUBLIC",
            # hamoon_runtime is cluster-wide; dropped only if nothing depends on it.
            """
            DO $$
            BEGIN
              IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'hamoon_runtime') THEN
                DROP ROLE hamoon_runtime;
              END IF;
            END $$
            """,
        ]
    )
