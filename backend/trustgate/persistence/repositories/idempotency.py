"""Tenant-scoped idempotency key repository."""

import uuid
from typing import Any

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from trustgate.persistence.models_db import IdempotencyKeyModel
from trustgate.persistence.repositories.tenants import RepositoryError


class IdempotencyRepository:
    """Tenant-scoped repository for (tenant_id, key, endpoint) idempotency."""

    def __init__(self, session: Session) -> None:
        self._session = session

    def get_key(
        self,
        *,
        tenant_id: uuid.UUID,
        key: str,
        endpoint: str,
    ) -> IdempotencyKeyModel | None:
        """Fetch an idempotency record scoped to (tenant_id, key, endpoint)."""
        stmt = select(IdempotencyKeyModel).where(
            IdempotencyKeyModel.tenant_id == tenant_id,
            IdempotencyKeyModel.key == key,
            IdempotencyKeyModel.endpoint == endpoint,
        )
        return self._session.execute(stmt).scalar_one_or_none()

    def reserve_key(
        self,
        *,
        tenant_id: uuid.UUID,
        key: str,
        endpoint: str,
        request_hash: str,
    ) -> tuple[IdempotencyKeyModel, bool]:
        """Reserve an idempotency key or return existing; reject hash mismatch."""
        existing = self.get_key(tenant_id=tenant_id, key=key, endpoint=endpoint)
        if existing is not None:
            if existing.request_hash != request_hash:
                raise RepositoryError("Idempotency key reused with a different request payload.")
            return existing, False

        record = IdempotencyKeyModel(
            tenant_id=tenant_id,
            key=key,
            endpoint=endpoint,
            request_hash=request_hash,
        )
        try:
            with self._session.begin_nested():
                self._session.add(record)
                self._session.flush()
        except IntegrityError:
            existing_after = self.get_key(tenant_id=tenant_id, key=key, endpoint=endpoint)
            if existing_after is not None:
                if existing_after.request_hash != request_hash:
                    raise RepositoryError(
                        "Idempotency key reused with a different request payload."
                    ) from None
                return existing_after, False
            raise
        return record, True

    def store_response(
        self,
        *,
        tenant_id: uuid.UUID,
        key: str,
        endpoint: str,
        response_status: int,
        response_body: dict[str, Any],
    ) -> IdempotencyKeyModel:
        """Persist completed response status and body for an idempotency key."""
        record = self.get_key(tenant_id=tenant_id, key=key, endpoint=endpoint)
        if record is None:
            raise RepositoryError("Idempotency key not found for this tenant and endpoint.")
        record.response_status = response_status
        record.response_body = response_body
        self._session.flush()
        return record
