"""seed: internal test consent text test-internal-1 (approved for the test build only)

Revision ID: 0009
Revises: 0008

Must be retired (``retired_at``) before any non-test release; a legally
approved text replaces it in a later migration.
"""

from collections.abc import Sequence

from migrations._sql import run

revision: str = "0009"
down_revision: str | None = "0008"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

BODY = (
    "رضایت‌نامه‌ی آزمایشی (نسخه‌ی داخلی test-internal-1)\n\n"
    "با تأیید این متن اعلام می‌کنم:\n"
    "۱. مشترک این اشتراک گاز یا نماینده‌ی مجاز او هستم.\n"
    "۲. موافقم شماره اشتراک برای ثبت در سامانه کارور شرکت گاز ارسال شود.\n"
    "۳. موافقم کد تأیید به شماره‌ی موبایل ثبت‌شده‌ی این اشتراک در شرکت گاز پیامک شود.\n"
    "۴. می‌دانم این نسخه فقط برای آزمایش داخلی است و انصراف در ربات، درخواست ثبت‌شده در سامانه کارور را لغو نمی‌کند."
)


def _sql_literal(text: str) -> str:
    return "'" + text.replace("'", "''") + "'"


def upgrade() -> None:
    body = _sql_literal(BODY)
    run(
        [
            f"""
            INSERT INTO hamoon.consent_texts (kind, version, body, body_sha256)
            VALUES ('registration', 'test-internal-1', {body}, sha256(convert_to({body}, 'UTF8')))
            """
        ]
    )


def downgrade() -> None:
    # consent_texts are append-only (DELETE is blocked by a trigger); a seeded
    # text that may already be referenced by consents is never removed.
    raise RuntimeError("0009 cannot be downgraded: consent texts are append-only")
