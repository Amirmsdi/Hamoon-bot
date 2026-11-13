"""Audit writer. The database validates event types and metadata (0004)."""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection

from hamoon.audit.sanitizer import sanitize_metadata

_INSERT = text(
    """
    INSERT INTO hamoon.audit_events
      (event_type, severity, actor_type, actor_user_id, subject_user_id, request_id,
       subscription_id, outcome, http_status, correlation_id, source, metadata)
    VALUES
      (:event_type, :severity, :actor_type, :actor_user_id, :subject_user_id, :request_id,
       :subscription_id, :outcome, :http_status, :correlation_id, :source, CAST(:metadata AS jsonb))
    """
)


@dataclass(frozen=True, slots=True)
class Actor:
    kind: str  # user | system
    user_id: int | None = None

    @staticmethod
    def user(user_id: int) -> Actor:
        return Actor("user", user_id)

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
    request_id: int | None = None,
    subscription_id: int | None = None,
    outcome: str | None = None,
    http_status: int | None = None,
    source: str = "bot",
    metadata: dict | None = None,
) -> None:
    await conn.execute(
        _INSERT,
        {
            "event_type": event_type,
            "severity": severity,
            "actor_type": actor.kind,
            "actor_user_id": actor.user_id,
            "subject_user_id": subject_user_id,
            "request_id": request_id,
            "subscription_id": subscription_id,
            "outcome": outcome,
            "http_status": http_status,
            "correlation_id": correlation_id,
            "source": source,
            "metadata": json.dumps(sanitize_metadata(metadata or {})),
        },
    )
