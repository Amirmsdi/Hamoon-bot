"""seed: inline consent notice inline-1 (no separate consent step in the bot)

Revision ID: 0013
Revises: 0012

The bot no longer shows a consent page with accept/decline buttons. The prompt for the
subscription number carries this one-line notice instead, and *sending the number* is
recorded as acceptance of exactly this text (same C5 rule as before: no request reaches
Karvar without an accepted consent row; nothing is relaxed). Data only, append-only:
retire the previous registration text, insert this one, add the audit enum value
``consent_version = inline-1``.
"""

from collections.abc import Sequence

from migrations._sql import run

revision: str = "0013"
down_revision: str | None = "0012"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

VERSION = "inline-1"
BODY = (
    "با ارسال شماره اشتراک، این شماره برای ثبت در سامانه کارور شرکت گاز ارسال می‌شود و "
    "کد تأیید به شماره‌ی موبایل ثبت‌شده‌ی این اشتراک پیامک می‌شود."
)


def _sql_literal(text: str) -> str:
    return "'" + text.replace("'", "''") + "'"


def upgrade() -> None:
    body = _sql_literal(BODY)
    run(
        [
            # one active text per kind (uq_consent_texts_one_active): retire test-internal-1 (0009 planned
            # this; retired_at is the only column that may change, once). It stays referenced by old consents.
            """UPDATE hamoon.consent_texts SET retired_at = pg_catalog.clock_timestamp()
                WHERE kind = 'registration' AND retired_at IS NULL""",
            f"""
            INSERT INTO hamoon.consent_texts (kind, version, body, body_sha256)
            VALUES ('registration', '{VERSION}', {body}, sha256(convert_to({body}, 'UTF8')))
            """,
            f"""UPDATE hamoon.audit_metadata_keys SET enum_values = enum_values || ARRAY['{VERSION}']::text[]
                WHERE key = 'consent_version'""",
        ]
    )


def downgrade() -> None:
    # consent_texts are append-only (DELETE is blocked by a trigger) and may be referenced.
    raise RuntimeError("0013 cannot be downgraded: consent texts are append-only")
