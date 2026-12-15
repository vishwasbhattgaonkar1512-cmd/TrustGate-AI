"""Append-only, tenant-scoped hash-chained audit event repository."""

import uuid
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from trustgate.core.canonical import canonicalise_bytes
from trustgate.core.fingerprint import hash_canonical_bytes
from trustgate.persistence.models_db import AuditEventModel, TenantModel
from trustgate.persistence.repositories.tenants import RepositoryError
from trustgate.security.redaction import redact_secrets


def compute_audit_event_hash(
    *,
    tenant_id: uuid.UUID,
    seq: int,
    event_type: str,
    actor_id: uuid.UUID | None,
    payload: dict[str, Any],
    prev_hash: str | None,
) -> str:
    """Compute deterministic SHA-256 hash for an audit event."""
    material = {
        "actor_id": str(actor_id) if actor_id is not None else None,
        "event_type": event_type,
        "payload": redact_secrets(payload),
        "prev_hash": prev_hash,
        "seq": seq,
        "tenant_id": str(tenant_id),
    }
    return hash_canonical_bytes(canonicalise_bytes(material)).digest


class AuditEventRepository:
    """Append-only, per-tenant hash-chained audit log repository."""

    def __init__(self, session: Session) -> None:
        self._session = session

    def append_event(
        self,
        *,
        tenant_id: uuid.UUID,
        event_type: str,
        payload: dict[str, Any],
        actor_id: uuid.UUID | None = None,
    ) -> AuditEventModel:
        """Lock tenant row, allocate next seq, chain prev_hash, and append event."""
        tenant = self._session.execute(
            select(TenantModel).where(TenantModel.id == tenant_id).with_for_update()
        ).scalar_one_or_none()
        if tenant is None:
            raise RepositoryError("Tenant not found for audit event.")

        latest = self.get_latest_event(tenant_id=tenant_id)
        next_seq = (latest.seq + 1) if latest is not None else 1
        prev_hash = latest.event_hash if latest is not None else None

        redacted_payload = redact_secrets(payload)
        event_hash = compute_audit_event_hash(
            tenant_id=tenant_id,
            seq=next_seq,
            event_type=event_type,
            actor_id=actor_id,
            payload=redacted_payload,
            prev_hash=prev_hash,
        )

        event = AuditEventModel(
            tenant_id=tenant_id,
            seq=next_seq,
            event_type=event_type,
            actor_id=actor_id,
            payload=redacted_payload,
            prev_hash=prev_hash,
            event_hash=event_hash,
        )
        self._session.add(event)
        self._session.flush()
        return event

    def get_event(
        self,
        *,
        tenant_id: uuid.UUID,
        event_id: uuid.UUID,
    ) -> AuditEventModel | None:
        """Fetch an audit event only if it belongs to tenant_id."""
        stmt = select(AuditEventModel).where(
            AuditEventModel.tenant_id == tenant_id,
            AuditEventModel.id == event_id,
        )
        return self._session.execute(stmt).scalar_one_or_none()

    def get_latest_event(self, *, tenant_id: uuid.UUID) -> AuditEventModel | None:
        """Return the latest audit event for tenant_id, or None."""
        stmt = (
            select(AuditEventModel)
            .where(AuditEventModel.tenant_id == tenant_id)
            .order_by(AuditEventModel.seq.desc())
            .limit(1)
        )
        return self._session.execute(stmt).scalar_one_or_none()

    def list_events(
        self,
        *,
        tenant_id: uuid.UUID,
        after_seq: int = 0,
    ) -> list[AuditEventModel]:
        """List audit events for tenant_id ordered by seq ascending."""
        stmt = (
            select(AuditEventModel)
            .where(
                AuditEventModel.tenant_id == tenant_id,
                AuditEventModel.seq > after_seq,
            )
            .order_by(AuditEventModel.seq.asc())
        )
        return list(self._session.execute(stmt).scalars().all())
