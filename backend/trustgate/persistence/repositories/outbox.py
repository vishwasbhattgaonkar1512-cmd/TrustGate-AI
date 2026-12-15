"""Tenant-scoped transactional outbox repository for DomainEventModel."""

import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from trustgate.persistence.models_db import DomainEventModel
from trustgate.persistence.repositories.tenants import RepositoryError


class DomainEventRepository:
    """Tenant-scoped outbox repository for at-least-once event delivery."""

    def __init__(self, session: Session) -> None:
        self._session = session

    def enqueue_event(
        self,
        *,
        tenant_id: uuid.UUID,
        event_type: str,
        aggregate_type: str,
        aggregate_id: uuid.UUID,
        payload: dict[str, Any],
    ) -> DomainEventModel:
        """Insert an outbox event within the caller's transaction."""
        event = DomainEventModel(
            tenant_id=tenant_id,
            event_type=event_type,
            aggregate_type=aggregate_type,
            aggregate_id=aggregate_id,
            payload=payload,
        )
        self._session.add(event)
        self._session.flush()
        return event

    def get_event(
        self,
        *,
        tenant_id: uuid.UUID,
        event_id: uuid.UUID,
    ) -> DomainEventModel | None:
        """Fetch a domain event only if it belongs to tenant_id."""
        stmt = select(DomainEventModel).where(
            DomainEventModel.tenant_id == tenant_id,
            DomainEventModel.id == event_id,
        )
        return self._session.execute(stmt).scalar_one_or_none()

    def list_pending(
        self,
        *,
        tenant_id: uuid.UUID,
        limit: int = 100,
    ) -> list[DomainEventModel]:
        """List unpublished outbox events for tenant_id in deterministic order."""
        stmt = (
            select(DomainEventModel)
            .where(
                DomainEventModel.tenant_id == tenant_id,
                DomainEventModel.published_at.is_(None),
            )
            .order_by(DomainEventModel.created_at.asc())
            .limit(limit)
        )
        return list(self._session.execute(stmt).scalars().all())

    def mark_published(
        self,
        *,
        tenant_id: uuid.UUID,
        event_id: uuid.UUID,
    ) -> DomainEventModel:
        """Mark an outbox event as published within tenant_id."""
        event = self.get_event(tenant_id=tenant_id, event_id=event_id)
        if event is None:
            raise RepositoryError("Domain event not found for the specified tenant.")
        event.published_at = datetime.now(UTC)
        self._session.flush()
        return event
