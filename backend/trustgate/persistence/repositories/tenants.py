"""Tenant and user repositories for TrustGate AI."""

import uuid
from typing import Any

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from trustgate.persistence.models_db import TenantModel, UserModel


class RepositoryError(RuntimeError):
    """Raised when a repository operation violates domain or integrity invariants."""


class TenantRepository:
    """Root-level tenant provisioning and lookup repository."""

    def __init__(self, session: Session) -> None:
        self._session = session

    def create_tenant(self, *, slug: str, name: str) -> TenantModel:
        """Create a new tenant; caller owns the transaction boundary."""
        tenant = TenantModel(slug=slug, name=name)
        self._session.add(tenant)
        try:
            self._session.flush()
        except IntegrityError as exc:
            raise RepositoryError(f"Tenant with slug '{slug}' already exists.") from exc
        return tenant

    def get_tenant_by_slug(self, *, slug: str) -> TenantModel | None:
        """Look up a tenant by its unique slug."""
        stmt = select(TenantModel).where(TenantModel.slug == slug)
        return self._session.execute(stmt).scalar_one_or_none()

    def list_tenant_ids(self) -> list[uuid.UUID]:
        """Return all tenant IDs ordered by creation time (read-only)."""
        stmt = select(TenantModel.id).order_by(TenantModel.created_at.asc())
        return list(self._session.execute(stmt).scalars().all())


class UserRepository:
    """Tenant-scoped user repository (no password/JWT logic)."""

    def __init__(self, session: Session) -> None:
        self._session = session

    def create_user(
        self,
        *,
        tenant_id: uuid.UUID,
        email: str,
        role: str,
    ) -> UserModel:
        """Create a user scoped strictly to tenant_id."""
        user = UserModel(tenant_id=tenant_id, email=email, role=role)
        self._session.add(user)
        try:
            self._session.flush()
        except IntegrityError as exc:
            raise RepositoryError("User already exists in this tenant or tenant invalid.") from exc
        return user

    def get_user_by_email(
        self,
        *,
        tenant_id: uuid.UUID,
        email: str,
    ) -> UserModel | None:
        """Look up a user by email within the specified tenant_id only."""
        stmt = select(UserModel).where(
            UserModel.tenant_id == tenant_id,
            UserModel.email == email,
        )
        return self._session.execute(stmt).scalar_one_or_none()


def _unwrap_scalar(result: Any) -> Any:
    return result.scalar_one_or_none()
