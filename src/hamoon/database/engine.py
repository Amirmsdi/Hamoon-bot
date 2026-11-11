"""Async engine and session factory construction."""

from __future__ import annotations

from dataclasses import dataclass

from sqlalchemy import text
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from hamoon.core.config import Settings


def build_engine(settings: Settings, *, application_name: str = "hamoon") -> AsyncEngine:
    return create_async_engine(
        settings.database_url,
        echo=settings.db_echo,
        hide_parameters=True,  # never put bound parameters in exception messages
        pool_size=settings.db_pool_size,
        max_overflow=settings.db_max_overflow,
        pool_timeout=settings.db_pool_timeout_s,
        pool_pre_ping=True,
        connect_args={
            "ssl": settings.db_sslmode,
            "timeout": settings.db_connect_timeout_s,
            "server_settings": {"application_name": application_name},
        },
    )


def build_session_factory(engine: AsyncEngine) -> async_sessionmaker[AsyncSession]:
    return async_sessionmaker(engine, expire_on_commit=False, autoflush=False)


@dataclass(frozen=True, slots=True)
class DatabaseInfo:
    server_version_num: int
    database: str
    user: str


async def check_connection(engine: AsyncEngine) -> DatabaseInfo:
    """Round-trip to the server; raises if the database is unreachable."""
    async with engine.connect() as conn:
        row = (
            await conn.execute(
                text(
                    "SELECT current_setting('server_version_num')::int, "
                    "current_database(), current_user"
                )
            )
        ).one()
    return DatabaseInfo(server_version_num=row[0], database=row[1], user=row[2])
