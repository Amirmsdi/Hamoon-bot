"""``python -m hamoon.bot`` — build and run the test bot.

Startup is fail-fast: settings, key rings, database schema and the consent
text are checked before polling starts. The bot never calls Karvar on startup.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import sys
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
from hamoon.bot import handlers
from hamoon.core.config import (
    describe_validation_error,
    get_settings,
    load_bot_settings,
    load_crypto_settings,
    load_karvar_settings,
)
from hamoon.core.crypto import KeyConfigError, build_crypto
from hamoon.core.logging import setup_logging
from hamoon.database.engine import build_engine
from hamoon.karvar.client import KarvarClient
from hamoon.services.recovery import ensure_partitions, run_recovery
from hamoon.services.registration import RegistrationService

log = logging.getLogger("hamoon.bot")

_REQUIRED_TABLES = (
    "hamoon.users", "hamoon.user_sessions", "hamoon.consent_texts", "hamoon.consents",
    "hamoon.registration_requests", "hamoon.subscriptions", "hamoon.review_cases",
    "hamoon.karvar_api_calls", "hamoon.audit_events", "hamoon.worker_runs",
)


async def _check_database(engine, consent_version: str) -> None:
    async with engine.connect() as conn:
        for table in _REQUIRED_TABLES:
            if (await conn.execute(text("SELECT to_regclass(:t)"), {"t": table})).scalar() is None:
                raise SystemExit(f"database schema missing ({table}); run the migrations first")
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
    except KeyConfigError as exc:
        raise SystemExit(f"encryption keys invalid: {exc}") from None

    engine = build_engine(settings, application_name="hamoon-bot")
    karvar = KarvarClient(karvar_settings)
    log.info("karvar enabled business calls: %s", ",".join(sorted(karvar_settings.enabled_calls)) or "none")
    service = RegistrationService(engine, keys, karvar, karvar_settings, bot_settings.consent_version)

    async def audit_denied() -> None:
        async with engine.begin() as conn:
            await write_event(conn, "security.access_denied", actor=Actor.system(), severity="warning",
                              correlation_id=uuid.uuid4(), metadata={"reason": "not_allowlisted"})

    async def recovery_loop() -> None:
        while True:
            try:
                await ensure_partitions(engine)
                result = await run_recovery(engine, karvar_settings)
                if result and result["succeeded"]:
                    log.info("recovery: %s", result)
            except Exception as exc:  # keep the loop alive
                log.error("recovery loop error: %s", type(exc).__name__)
            await asyncio.sleep(bot_settings.recovery_interval_s)

    async def post_init(app: Application) -> None:
        await _check_database(engine, bot_settings.consent_version)
        app.bot_data["recovery_task"] = asyncio.create_task(recovery_loop())

    async def post_shutdown(app: Application) -> None:
        task = app.bot_data.get("recovery_task")
        if task:
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task
        await karvar.aclose()
        await engine.dispose()

    app = (
        Application.builder()
        .token(bot_settings.bot_token.get_secret_value())
        .post_init(post_init)
        .post_shutdown(post_shutdown)
        .concurrent_updates(False)  # updates processed in order (single test user)
        .build()
    )
    app.bot_data.update(
        service=service, allowed_ids=bot_settings.allowed_telegram_ids, audit_denied=audit_denied
    )
    app.add_handler(TypeHandler(Update, handlers.gate), group=-1)
    app.add_handler(CommandHandler("start", handlers.start))
    app.add_handler(CommandHandler("help", handlers.help_cmd))
    app.add_handler(CallbackQueryHandler(handlers.on_callback))
    app.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND & filters.ChatType.PRIVATE, handlers.on_text))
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
    app.run_polling(allowed_updates=["message", "callback_query"], drop_pending_updates=True)


if __name__ == "__main__":
    main()
