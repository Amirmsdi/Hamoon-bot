"""Audit writer. The database validates event types and metadata (0004)."""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection

from hamoon.audit.sanitizer import sanitize_metadata

_BASE_COLUMNS = (
    "event_type", "severity", "actor_type", "actor_user_id", "subject_user_id", "request_id",
    "subscription_id", "outcome", "http_status", "correlation_id", "source",
)
# Added by migration 0010; only sent when set, so the user bot keeps working on a 0009 schema.
_ADMIN_COLUMNS = ("actor_admin_id", "subject_admin_id")


def _insert_sql(columns: tuple[str, ...]):
    cols = ", ".join((*columns, "metadata"))
    values = ", ".join((*(f":{c}" for c in columns), "CAST(:metadata AS jsonb)"))
    return text(f"INSERT INTO hamoon.audit_events ({cols}) VALUES ({values})")  # noqa: S608 - constant columns


_INSERT = _insert_sql(_BASE_COLUMNS)
_INSERT_ADMIN = _insert_sql(_BASE_COLUMNS + _ADMIN_COLUMNS)


@dataclass(frozen=True, slots=True)
class Actor:
    kind: str  # user | admin | system
    user_id: int | None = None
    admin_id: int | None = None

    @staticmethod
    def user(user_id: int) -> Actor:
        return Actor("user", user_id)

    @staticmethod
    def admin(admin_id: int) -> Actor:
        return Actor("admin", None, admin_id)

    @staticmethod
    def system() -> Actor:
        return Actor("system", None)


async def write_event(
    conn: AsyncConnection,
    event_type: str,
    *,
    actor: Actor,
    correlation_id: uuid.UUID,
    severity: str = "info",
    subject_user_id: int | None = None,
    subject_admin_id: int | None = None,
    request_id: int | None = None,
    subscription_id: int | None = None,
    outcome: str | None = None,
    http_status: int | None = None,
    source: str = "bot",
    metadata: dict | None = None,
) -> None:
    params = {
            "event_type": event_type,
            "severity": severity,
            "actor_type": actor.kind,
            "actor_user_id": actor.user_id,
            "actor_admin_id": actor.admin_id,
            "subject_user_id": subject_user_id,
            "subject_admin_id": subject_admin_id,
            "request_id": request_id,
            "subscription_id": subscription_id,
            "outcome": outcome,
            "http_status": http_status,
            "correlation_id": correlation_id,
            "source": source,
            "metadata": json.dumps(sanitize_metadata(metadata or {})),
    }
    if actor.admin_id is None and subject_admin_id is None:
        for c in _ADMIN_COLUMNS:
            params.pop(c)
        await conn.execute(_INSERT, params)
    else:
        await conn.execute(_INSERT_ADMIN, params)
