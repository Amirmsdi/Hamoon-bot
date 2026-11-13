"""Integration tests: need a reachable PostgreSQL configured via DB_* variables.

Run with ``docker compose --profile test run --rm tests``.
"""

import asyncio
import os
from pathlib import Path

import pytest
from sqlalchemy import text

from hamoon.core.config import load_settings
from hamoon.database.engine import build_engine, build_session_factory, check_connection

pytestmark = pytest.mark.integration

MIN_SERVER_VERSION_NUM = 170000  # PostgreSQL 17


@pytest.fixture
async def engine():
    eng = build_engine(load_settings(), application_name="hamoon-tests")
    yield eng
    await eng.dispose()


async def test_connection_and_server_version(engine):
    info = await check_connection(engine)
    settings = load_settings()
    assert info.server_version_num >= MIN_SERVER_VERSION_NUM
    assert info.database == settings.db_name
    assert info.user == settings.db_user


async def test_session_roundtrip_and_rollback(engine):
    sessions = build_session_factory(engine)
    async with sessions() as session:
        async with session.begin():
            await session.execute(text("CREATE TEMP TABLE phase1_probe (v int) ON COMMIT DROP"))
            await session.execute(text("INSERT INTO phase1_probe VALUES (1), (2)"))
            total = (await session.execute(text("SELECT sum(v) FROM phase1_probe"))).scalar_one()
            assert total == 3


async def test_concurrent_connections_from_pool(engine):
    async def one(i: int) -> int:
        async with engine.connect() as conn:
            # Explicit cast: an untyped "$1" is inferred as text by PostgreSQL,
            # and asyncpg (strictly typed) then rejects a Python int.
            stmt = text("SELECT CAST(:i AS integer)")
            return (await conn.execute(stmt, {"i": i})).scalar_one()

    assert sorted(await asyncio.gather(*(one(i) for i in range(5)))) == list(range(5))


async def test_application_name_is_set(engine):
    async with engine.connect() as conn:
        name = (await conn.execute(text("SHOW application_name"))).scalar_one()
    assert name == "hamoon-tests"


@pytest.mark.skipif(
    os.environ.get("HAMOON_TEST_ALLOW_MIGRATE") != "1",
    reason="applies migrations; requires explicit approval (HAMOON_TEST_ALLOW_MIGRATE=1)",
)
def test_alembic_upgrade_head_runs():
    from alembic import command
    from alembic.config import Config

    root = Path(__file__).resolve().parents[2]
    cfg = Config(str(root / "alembic.ini"))
    command.upgrade(cfg, "head")
