"""``python -m hamoon.database.healthcheck`` — exit 0 if the database is reachable.

Prints only non-sensitive facts (server version, database and role names).
"""

from __future__ import annotations

import asyncio
import logging
import sys

from hamoon.core.config import get_settings
from hamoon.core.logging import setup_logging
from hamoon.database.engine import build_engine, check_connection

log = logging.getLogger("hamoon.healthcheck")


async def _run() -> int:
    settings = get_settings()
    engine = build_engine(settings, application_name="hamoon-healthcheck")
    try:
        info = await check_connection(engine)
    except Exception as exc:  # noqa: BLE001 - report any failure as unhealthy
        # Exception type only: driver messages can echo host/user details.
        log.error("database unreachable: %s", type(exc).__name__)
        return 1
    finally:
        await engine.dispose()
    log.info(
        "database ok: server_version_num=%s database=%s user=%s env=%s",
        info.server_version_num,
        info.database,
        info.user,
        settings.app_env.value,
    )
    return 0


def main() -> None:
    setup_logging(get_settings().log_level)
    sys.exit(asyncio.run(_run()))


if __name__ == "__main__":
    main()
