"""Tamper-evident audit history query service."""

import uuid
from typing import Any

from sqlalchemy.orm import Session

from trustgate.persistence.repositories import AuditEventRepository


def list_audit_events(
    *,
    session: Session,
    tenant_id: uuid.UUID,
    after_seq: int = 0,
    limit: int = 100,
) -> list[dict[str, Any]]:
    """Return tenant-scoped tamper-evident audit events ordered by seq ascending."""
    rows = AuditEventRepository(session).list_events(
        tenant_id=tenant_id,
        after_seq=after_seq,
    )[:limit]
    return [
        {
            "id": str(r.id),
            "seq": r.seq,
            "event_type": r.event_type,
            "actor_id": str(r.actor_id) if r.actor_id else None,
            "payload": r.payload,
            "prev_hash": r.prev_hash,
            "event_hash": r.event_hash,
            "created_at": r.created_at.isoformat() if r.created_at else None,
        }
        for r in rows
    ]
