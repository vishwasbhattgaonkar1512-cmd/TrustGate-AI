"""Tenant-scoped component and component-version repositories."""

import uuid
from typing import Any

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from trustgate.persistence.models_db import ComponentModel, ComponentVersionModel
from trustgate.persistence.repositories.tenants import RepositoryError


class ComponentRepository:
    """Tenant-scoped repository for logical components."""

    def __init__(self, session: Session) -> None:
        self._session = session

    def get_component(
        self,
        *,
        tenant_id: uuid.UUID,
        component_id: uuid.UUID,
    ) -> ComponentModel | None:
        """Fetch a component only if it belongs to tenant_id."""
        stmt = select(ComponentModel).where(
            ComponentModel.tenant_id == tenant_id,
            ComponentModel.id == component_id,
        )
        return self._session.execute(stmt).scalar_one_or_none()

    def list_components(
        self,
        *,
        tenant_id: uuid.UUID,
        component_type: str | None = None,
    ) -> list[ComponentModel]:
        """List components belonging strictly to tenant_id."""
        stmt = select(ComponentModel).where(ComponentModel.tenant_id == tenant_id)
        if component_type is not None:
            stmt = stmt.where(ComponentModel.component_type == component_type)
        stmt = stmt.order_by(ComponentModel.created_at.asc())
        return list(self._session.execute(stmt).scalars().all())

    def get_or_create_component(
        self,
        *,
        tenant_id: uuid.UUID,
        component_key: str,
        component_type: str,
        display_source: str,
    ) -> tuple[ComponentModel, bool]:
        """Return (component, created) idempotently for (tenant_id, component_key)."""
        stmt = select(ComponentModel).where(
            ComponentModel.tenant_id == tenant_id,
            ComponentModel.component_key == component_key,
        )
        existing = self._session.execute(stmt).scalar_one_or_none()
        if existing is not None:
            return existing, False

        comp = ComponentModel(
            tenant_id=tenant_id,
            component_key=component_key,
            component_type=component_type,
            display_source=display_source,
        )
        try:
            with self._session.begin_nested():
                self._session.add(comp)
                self._session.flush()
        except IntegrityError:
            existing_after = self._session.execute(stmt).scalar_one_or_none()
            if existing_after is not None:
                return existing_after, False
            raise
        return comp, True


class ComponentVersionRepository:
    """Append-only, tenant-scoped repository for component versions."""

    def __init__(self, session: Session) -> None:
        self._session = session

    def create_version(
        self,
        *,
        tenant_id: uuid.UUID,
        component_id: uuid.UUID,
        fingerprint: str,
        canonical_version: str,
        snapshot: dict[str, Any],
        submitted_version: str | None = None,
    ) -> tuple[ComponentVersionModel, bool]:
        """Register an append-only version for a tenant-owned component."""
        comp = self._session.execute(
            select(ComponentModel).where(
                ComponentModel.tenant_id == tenant_id,
                ComponentModel.id == component_id,
            )
        ).scalar_one_or_none()
        if comp is None:
            raise RepositoryError("Component not found for the specified tenant.")

        existing_stmt = select(ComponentVersionModel).where(
            ComponentVersionModel.tenant_id == tenant_id,
            ComponentVersionModel.component_id == component_id,
            ComponentVersionModel.fingerprint == fingerprint,
        )
        existing = self._session.execute(existing_stmt).scalar_one_or_none()
        if existing is not None:
            return existing, False

        version = ComponentVersionModel(
            tenant_id=tenant_id,
            component_id=component_id,
            submitted_version=submitted_version,
            fingerprint=fingerprint,
            canonical_version=canonical_version,
            snapshot=snapshot,
        )
        try:
            with self._session.begin_nested():
                self._session.add(version)
                self._session.flush()
        except IntegrityError:
            existing_after = self._session.execute(existing_stmt).scalar_one_or_none()
            if existing_after is not None:
                return existing_after, False
            raise
        return version, True

    def set_current_version(
        self,
        *,
        tenant_id: uuid.UUID,
        component_id: uuid.UUID,
        version_id: uuid.UUID,
    ) -> ComponentModel:
        """Bind current_version_id after verifying tenant + component ownership."""
        comp = self._session.execute(
            select(ComponentModel).where(
                ComponentModel.tenant_id == tenant_id,
                ComponentModel.id == component_id,
            )
        ).scalar_one_or_none()
        if comp is None:
            raise RepositoryError("Component not found for the specified tenant.")

        ver = self._session.execute(
            select(ComponentVersionModel).where(
                ComponentVersionModel.tenant_id == tenant_id,
                ComponentVersionModel.component_id == component_id,
                ComponentVersionModel.id == version_id,
            )
        ).scalar_one_or_none()
        if ver is None:
            raise RepositoryError("Component version not found for this tenant and component.")

        comp.current_version_id = ver.id
        self._session.flush()
        return comp
