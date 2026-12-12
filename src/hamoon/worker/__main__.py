"""``python -m hamoon.worker`` — background jobs. Never calls Karvar.

Every interval: audit partitions, recovery (stale in-flight / expiry / consent
timeout) and expiry of review proposals older than 7 days. Each job records a
``worker_runs`` row and is safe to run concurrently (one running instance per job,
``FOR UPDATE SKIP LOCKED`` per item).
"""

from __future__ import annotations

import asyncio
import logging
import os
import signal
import sys
import time
from pathlib import Path

from pydantic import ValidationError

from hamoon.core.config import describe_validation_error, get_settings, load_worker_settings
from hamoon.core.logging import setup_logging
from hamoon.database.engine import build_engine
from hamoon.services.recovery import ensure_partitions, run_recovery
from hamoon.services.review import expire_overdue_proposals

log = logging.getLogger("hamoon.worker")
# Touched after every loop; the container healthcheck fails when it gets old
# (the loop is stuck), not merely when the process is alive.
HEARTBEAT = Path(os.environ.get("WORKER_HEARTBEAT_FILE", "/tmp/hamoon-worker.heartbeat"))  # noqa: S108


def beat() -> None:
    try:
        HEARTBEAT.write_text(str(int(time.time())))
    except OSError as exc:
        log.warning("heartbeat not written: %s", type(exc).__name__)


def healthy(max_age_s: float) -> bool:
    try:
        return time.time() - int(HEARTBEAT.read_text().strip()) <= max_age_s
    except (OSError, ValueError):
        return False


async def run_once(engine, settings) -> None:
    jobs = (
        ("partitions", lambda: ensure_partitions(engine)),
        ("recovery", lambda: run_recovery(engine, settings)),
        ("review_expiry", lambda: expire_overdue_proposals(engine)),
    )
    for name, job in jobs:
        try:
            result = await job()
            if isinstance(result, dict) and result.get("checked"):
                log.info("%s: %s", name, result)
        except Exception as exc:  # noqa: BLE001 - keep the loop alive; type only (no data)
            log.error("%s failed: %s", name, type(exc).__name__)


async def _main(stop: asyncio.Event) -> None:
    settings = load_worker_settings()
    engine = build_engine(get_settings(), application_name="hamoon-worker")
    log.info("worker started (interval %ss)", settings.interval_s)
    try:
        while not stop.is_set():
            await run_once(engine, settings)
            beat()
            try:
                await asyncio.wait_for(stop.wait(), timeout=settings.interval_s)
            except TimeoutError:
                pass
    finally:
        await engine.dispose()
        log.info("worker stopped")


def main() -> None:
    if sys.argv[1:2] == ["--healthcheck"]:  # used by the container healthcheck
        interval = int(os.environ.get("WORKER_INTERVAL_S", "60"))
        sys.exit(0 if healthy(3 * interval + 30) else 1)
    try:
        setup_logging(get_settings().log_level)
    except ValidationError as exc:
        print(describe_validation_error(exc), file=sys.stderr)
        sys.exit(2)

    async def runner() -> None:
        stop = asyncio.Event()
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGTERM, signal.SIGINT):
            loop.add_signal_handler(sig, stop.set)
        await _main(stop)

    try:
        asyncio.run(runner())
    except ValidationError as exc:
        print(describe_validation_error(exc), file=sys.stderr)
        sys.exit(2)


if __name__ == "__main__":
    main()
