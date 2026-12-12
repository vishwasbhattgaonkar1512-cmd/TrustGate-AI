"""Tenant-scoped baseline repository preserving single-active-baseline invariant."""

import uuid
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from trustgate.persistence.models_db import (
    BaselineModel,
    ComponentVersionModel,
    DecisionModel,
    UserModel,
)
from trustgate.persistence.repositories.tenants import RepositoryError


class BaselineRepository:
    """Tenant-scoped repository for human-approved component baselines."""

    def __init__(self, session: Session) -> None:
        self._session = session

    def get_baseline(
        self,
        *,
        tenant_id: uuid.UUID,
        baseline_id: uuid.UUID,
    ) -> BaselineModel | None:
        """Fetch a baseline only if it belongs to tenant_id."""
        stmt = select(BaselineModel).where(
            BaselineModel.tenant_id == tenant_id,
            BaselineModel.id == baseline_id,
        )
        return self._session.execute(stmt).scalar_one_or_none()

    def get_active_baseline(
        self,
        *,
        tenant_id: uuid.UUID,
        component_id: uuid.UUID,
    ) -> BaselineModel | None:
        """Fetch the currently active baseline for (tenant_id, component_id)."""
        stmt = select(BaselineModel).where(
            BaselineModel.tenant_id == tenant_id,
            BaselineModel.component_id == component_id,
            BaselineModel.is_active.is_(True),
        )
        return self._session.execute(stmt).scalar_one_or_none()

    def list_baselines(
        self,
        *,
        tenant_id: uuid.UUID,
        component_id: uuid.UUID,
    ) -> list[BaselineModel]:
        """List all historical and active baselines for (tenant_id, component_id)."""
        stmt = (
            select(BaselineModel)
            .where(
                BaselineModel.tenant_id == tenant_id,
                BaselineModel.component_id == component_id,
            )
            .order_by(BaselineModel.approved_at.asc())
        )
        return list(self._session.execute(stmt).scalars().all())

    def approve_and_activate_baseline(
        self,
        *,
        tenant_id: uuid.UUID,
        component_id: uuid.UUID,
        component_version_id: uuid.UUID,
        decision_id: uuid.UUID,
        approved_by: uuid.UUID,
        fingerprint: str,
    ) -> BaselineModel:
        """Supersede any active baseline and activate a human-approved baseline.

        Authorization of the approver belongs to the calling service; this
        method verifies tenant/component/version/decision/user ownership and
        performs the transition atomically within the caller's transaction.
        """
        ver = self._session.execute(
            select(ComponentVersionModel).where(
                ComponentVersionModel.tenant_id == tenant_id,
                ComponentVersionModel.component_id == component_id,
                ComponentVersionModel.id == component_version_id,
            )
        ).scalar_one_or_none()
        if ver is None:
            raise RepositoryError("Component version not found for this tenant and component.")

        dec = self._session.execute(
            select(DecisionModel).where(
                DecisionModel.tenant_id == tenant_id,
                DecisionModel.component_id == component_id,
                DecisionModel.id == decision_id,
            )
        ).scalar_one_or_none()
        if dec is None:
            raise RepositoryError("Decision not found for this tenant and component.")

        approver = self._session.execute(
            select(UserModel).where(
                UserModel.tenant_id == tenant_id,
                UserModel.id == approved_by,
            )
        ).scalar_one_or_none()
        if approver is None:
            raise RepositoryError("Approving user not found for this tenant.")

        now = datetime.now(UTC)
        prev_active = self.get_active_baseline(tenant_id=tenant_id, component_id=component_id)
        if prev_active is not None:
            prev_active.is_active = False
            prev_active.superseded_at = now
            self._session.flush()

        new_baseline = BaselineModel(
            tenant_id=tenant_id,
            component_id=component_id,
            component_version_id=component_version_id,
            decision_id=decision_id,
            approved_by=approved_by,
            fingerprint=fingerprint,
            is_active=True,
            approved_at=now,
        )
        self._session.add(new_baseline)
        self._session.flush()
        return new_baseline
