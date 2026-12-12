"""PostgreSQL transactional outbox dispatcher (at-least-once delivery).

Crash Window Note:
    If the process crashes after a handler succeeds but before mark_published()
    commits, the event remains unpublished and will be redelivered on the next
    dispatch cycle. Registered handlers must therefore be idempotent.
"""

import logging
import uuid
from collections.abc import Callable
from contextlib import AbstractContextManager

from sqlalchemy.orm import Session

from trustgate.persistence.models_db import DomainEventModel
from trustgate.persistence.repositories import DomainEventRepository

logger = logging.getLogger(__name__)

EventHandler = Callable[[DomainEventModel], None]


class OutboxDispatchError(RuntimeError):
    """Raised when an outbox event cannot be routed or dispatched."""


class OutboxDispatcher:
    """Tenant-scoped outbox dispatcher routing supported domain events."""

    def __init__(self) -> None:
        self._handlers: dict[str, EventHandler] = {}

    def register_handler(self, event_type: str, handler: EventHandler) -> None:
        """Register an idempotent handler for a specific domain event type."""
        self._handlers[event_type] = handler

    def dispatch_pending(
        self,
        *,
        tenant_id: uuid.UUID,
        session_factory: Callable[[], AbstractContextManager[Session]],
        limit: int = 50,
    ) -> int:
        """Dispatch pending outbox events for tenant_id and mark published."""
        dispatched = 0
        with session_factory() as session:
            events = DomainEventRepository(session).list_pending(
                tenant_id=tenant_id, limit=limit
            )
            pending = [(ev.id, ev.event_type, ev) for ev in events]

        for event_id, event_type, event_obj in pending:
            handler = self._handlers.get(event_type)
            if handler is None:
                raise OutboxDispatchError(f"Unsupported domain event type: {event_type}")
            handler(event_obj)
            with session_factory() as session:
                DomainEventRepository(session).mark_published(
                    tenant_id=tenant_id, event_id=event_id
                )
            dispatched += 1
        return dispatched
