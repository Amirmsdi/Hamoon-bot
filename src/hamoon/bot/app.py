"""``python -m hamoon.bot`` — build and run the bot (user flow + admin console for admins).

Startup is fail-fast: settings, key rings, database schema and the consent
text are checked before polling starts. The bot never calls Karvar on startup.
"""

from __future__ import annotations

import logging
import sys
import time
import uuid

from pydantic import ValidationError
from sqlalchemy import text
from telegram import Update
from telegram.ext import (
    Application,
    CallbackQueryHandler,
    CommandHandler,
    MessageHandler,
    TypeHandler,
    filters,
)

from hamoon.audit.writer import Actor, write_event
from hamoon.bot import admin_panel, handlers
from hamoon.core.config import (
    describe_validation_error,
    get_settings,
    load_admin_crypto_settings,
    load_bot_settings,
    load_crypto_settings,
    load_karvar_settings,
)
from hamoon.core.crypto import KeyConfigError, build_admin_ring, build_crypto
from hamoon.core.logging import setup_logging
from hamoon.database.engine import build_engine
from hamoon.karvar.client import KarvarClient
from hamoon.services.admin import AdminService
from hamoon.services.console import ConsoleService
from hamoon.services.registration import RegistrationService
from hamoon.services.review import ReviewService

log = logging.getLogger("hamoon.bot")

# Telegram connectivity is intermittent: wait for it instead of crash-looping, and keep
# updates sent during an outage (stale keyno/OTP input is refused in the handlers).
CONNECT_TIMEOUT_S = 15.0
READ_TIMEOUT_S = 20.0
WRITE_TIMEOUT_S = 20.0
POLLING_KWARGS = {
    "allowed_updates": ["message", "callback_query"],
    "drop_pending_updates": False,
    "bootstrap_retries": -1,  # retry get_me / webhook bootstrap forever (with backoff)
}


def configure_timeouts(builder):
    """Same timeouts for normal API calls and for long-polling getUpdates."""
    return (
        builder.connect_timeout(CONNECT_TIMEOUT_S)
        .read_timeout(READ_TIMEOUT_S)
        .write_timeout(WRITE_TIMEOUT_S)
        .get_updates_connect_timeout(CONNECT_TIMEOUT_S)
        .get_updates_read_timeout(READ_TIMEOUT_S)
        .get_updates_write_timeout(WRITE_TIMEOUT_S)
    )

_REQUIRED_TABLES = (
    "hamoon.users", "hamoon.user_sessions", "hamoon.consent_texts", "hamoon.consents",
    "hamoon.registration_requests", "hamoon.subscriptions", "hamoon.review_cases",
    "hamoon.karvar_api_calls", "hamoon.audit_events", "hamoon.worker_runs",
    # admin console (migration 0010)
    "hamoon.admins", "hamoon.review_resolutions", "hamoon.review_evidence",
)


async def _check_database(engine, consent_version: str) -> None:
    async with engine.connect() as conn:
        for table in _REQUIRED_TABLES:
            if (await conn.execute(text("SELECT to_regclass(:t)"), {"t": table})).scalar() is None:
                raise SystemExit(f"database schema missing ({table}); run the migrations first")
        # admin console decisions need 0012 (Telegram MFA channel); user blocking needs 0011
        for fn, rev in (("hamoon.admin_sessions_channel_guard", "0012"), ("hamoon.users_status_guard", "0011")):
            if (await conn.execute(text("SELECT to_regproc(:f)"), {"f": fn})).scalar() is None:
                raise SystemExit(f"database schema is older than migration {rev}; run the migrations first")
        found = (
            await conn.execute(
                text(
                    "SELECT 1 FROM hamoon.consent_texts "
                    "WHERE kind = 'registration' AND version = :v AND retired_at IS NULL"
                ),
                {"v": consent_version},
            )
        ).first()
        if found is None:
            raise SystemExit(f"consent text {consent_version!r} not found; run migration 0009")


def build_application() -> Application:
    settings = get_settings()
    bot_settings = load_bot_settings()
    karvar_settings = load_karvar_settings()
    try:
        keys = build_crypto(load_crypto_settings())
        admin_ring = build_admin_ring(load_admin_crypto_settings(), keys.keyno_enc, keys.mobile_enc, keys.privacy_hmac)
    except KeyConfigError as exc:
        raise SystemExit(f"encryption keys invalid: {exc}") from None

    engine = build_engine(settings, application_name="hamoon-bot")
    karvar = KarvarClient(karvar_settings)
    log.info("karvar enabled business calls: %s", ",".join(sorted(karvar_settings.enabled_calls)) or "none")
    service = RegistrationService(engine, keys, karvar, karvar_settings, bot_settings.consent_version)

    async def audit_denied(reason: str = "not_allowlisted") -> None:
        async with engine.begin() as conn:
            await write_event(conn, "security.access_denied", actor=Actor.system(), severity="warning",
                              correlation_id=uuid.uuid4(), metadata={"reason": reason})

    async def post_init(app: Application) -> None:
        # Background jobs (recovery, partitions, proposal expiry) run in the worker service.
        await _check_database(engine, bot_settings.consent_version)

    async def post_shutdown(app: Application) -> None:
        await karvar.aclose()
        await engine.dispose()

    app = configure_timeouts(
        Application.builder()
        .token(bot_settings.bot_token.get_secret_value())
        .post_init(post_init)
        .post_shutdown(post_shutdown)
        .concurrent_updates(False)  # updates processed in order (single test user)
    ).build()
    app.bot_data.update(
        service=service, allowed_ids=bot_settings.allowed_telegram_ids, audit_denied=audit_denied,
        # admin console: shown only to active admins (hamoon.admins.telegram_id), RBAC in the services
        admins=AdminService(engine), review=ReviewService(engine, keys, admin_ring),
        console=ConsoleService(engine, keys, karvar_settings.enabled_calls), started_at=time.time(),
    )
    app.add_handler(TypeHandler(Update, handlers.gate), group=-1)
    app.add_handler(CommandHandler("start", handlers.start))
    app.add_handler(CommandHandler("help", handlers.help_cmd))
    app.add_handler(CallbackQueryHandler(admin_panel.on_admin_callback, pattern=r"^adm:"))
    app.add_handler(CallbackQueryHandler(handlers.on_callback))
    app.add_handler(CommandHandler("cancel", handlers.cancel_cmd))
    app.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND & filters.ChatType.PRIVATE, handlers.on_text))
    # anything else in a private chat (media, stickers, unknown commands): a menu hint only
    app.add_handler(MessageHandler(filters.ChatType.PRIVATE & (filters.COMMAND | ~filters.TEXT),
                                   handlers.on_unsupported))
    app.add_error_handler(handlers.on_error)
    return app


def main() -> None:
    try:
        settings = get_settings()
    except ValidationError as exc:
        print(describe_validation_error(exc), file=sys.stderr)
        sys.exit(2)
    setup_logging(settings.log_level)
    for noisy in ("telegram", "telegram.ext", "apscheduler", "httpx", "httpcore"):
        logging.getLogger(noisy).setLevel(logging.WARNING)
    try:
        app = build_application()
    except ValidationError as exc:
        log.error("%s", describe_validation_error(exc))
        sys.exit(2)
    except SystemExit as exc:
        log.error("%s", exc)
        sys.exit(2)
    app.run_polling(**POLLING_KWARGS)


if __name__ == "__main__":
    main()
