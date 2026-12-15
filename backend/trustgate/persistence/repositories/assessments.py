"""Tenant-scoped repositories for assessments, evidence, decisions, and material changes."""

import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from trustgate.persistence.models_db import (
    AssessmentModel,
    ComponentVersionModel,
    DecisionModel,
    EvidenceSnapshotModel,
    MaterialChangeModel,
)
from trustgate.persistence.repositories.tenants import RepositoryError


class AssessmentRepository:
    """Tenant-scoped repository for assessments."""

    def __init__(self, session: Session) -> None:
        self._session = session

    def create_assessment(
        self,
        *,
        tenant_id: uuid.UUID,
        component_id: uuid.UUID,
        component_version_id: uuid.UUID,
        status: str,
        stage: str,
    ) -> AssessmentModel:
        """Create an assessment after verifying tenant + component + version ownership."""
        ver = self._session.execute(
            select(ComponentVersionModel).where(
                ComponentVersionModel.tenant_id == tenant_id,
                ComponentVersionModel.component_id == component_id,
                ComponentVersionModel.id == component_version_id,
            )
        ).scalar_one_or_none()
        if ver is None:
            raise RepositoryError("Component version not found for this tenant and component.")

        assessment = AssessmentModel(
            tenant_id=tenant_id,
            component_id=component_id,
            component_version_id=component_version_id,
            status=status,
            stage=stage,
        )
        self._session.add(assessment)
        self._session.flush()
        return assessment

    def get_assessment(
        self,
        *,
        tenant_id: uuid.UUID,
        assessment_id: uuid.UUID,
    ) -> AssessmentModel | None:
        """Fetch an assessment only if it belongs to tenant_id."""
        stmt = select(AssessmentModel).where(
            AssessmentModel.tenant_id == tenant_id,
            AssessmentModel.id == assessment_id,
        )
        return self._session.execute(stmt).scalar_one_or_none()

    def list_assessments(
        self,
        *,
        tenant_id: uuid.UUID,
        component_id: uuid.UUID | None = None,
        status: str | None = None,
    ) -> list[AssessmentModel]:
        """List assessments belonging strictly to tenant_id."""
        stmt = select(AssessmentModel).where(AssessmentModel.tenant_id == tenant_id)
        if component_id is not None:
            stmt = stmt.where(AssessmentModel.component_id == component_id)
        if status is not None:
            stmt = stmt.where(AssessmentModel.status == status)
        stmt = stmt.order_by(AssessmentModel.created_at.asc())
        return list(self._session.execute(stmt).scalars().all())

    def update_status(
        self,
        *,
        tenant_id: uuid.UUID,
        assessment_id: uuid.UUID,
        status: str,
        stage: str,
    ) -> AssessmentModel:
        """Update assessment status/stage within tenant_id."""
        assessment = self.get_assessment(tenant_id=tenant_id, assessment_id=assessment_id)
        if assessment is None:
            raise RepositoryError("Assessment not found for the specified tenant.")
        assessment.status = status
        assessment.stage = stage
        assessment.updated_at = datetime.now(UTC)
        self._session.flush()
        return assessment


class EvidenceRepository:
    """Append-only, tenant-scoped repository for evidence snapshots."""

    def __init__(self, session: Session) -> None:
        self._session = session

    def create_evidence(
        self,
        *,
        tenant_id: uuid.UUID,
        assessment_id: uuid.UUID,
        kind: str,
        source: str,
        provenance: str,
        status: str,
        data: dict[str, Any],
        payload_hash: str,
        reason: str | None = None,
    ) -> EvidenceSnapshotModel:
        """Append an evidence snapshot after verifying assessment ownership."""
        assessment = self._session.execute(
            select(AssessmentModel).where(
                AssessmentModel.tenant_id == tenant_id,
                AssessmentModel.id == assessment_id,
            )
        ).scalar_one_or_none()
        if assessment is None:
            raise RepositoryError("Assessment not found for the specified tenant.")

        ev = EvidenceSnapshotModel(
            tenant_id=tenant_id,
            assessment_id=assessment_id,
            kind=kind,
            source=source,
            provenance=provenance,
            status=status,
            data=data,
            reason=reason,
            payload_hash=payload_hash,
        )
        self._session.add(ev)
        self._session.flush()
        return ev

    def get_evidence(
        self,
        *,
        tenant_id: uuid.UUID,
        evidence_id: uuid.UUID,
    ) -> EvidenceSnapshotModel | None:
        """Fetch an evidence snapshot only if it belongs to tenant_id."""
        stmt = select(EvidenceSnapshotModel).where(
            EvidenceSnapshotModel.tenant_id == tenant_id,
            EvidenceSnapshotModel.id == evidence_id,
        )
        return self._session.execute(stmt).scalar_one_or_none()

    def list_for_assessment(
        self,
        *,
        tenant_id: uuid.UUID,
        assessment_id: uuid.UUID,
    ) -> list[EvidenceSnapshotModel]:
        """List evidence snapshots for an assessment within tenant_id."""
        stmt = (
            select(EvidenceSnapshotModel)
            .where(
                EvidenceSnapshotModel.tenant_id == tenant_id,
                EvidenceSnapshotModel.assessment_id == assessment_id,
            )
            .order_by(EvidenceSnapshotModel.retrieved_at.asc())
        )
        return list(self._session.execute(stmt).scalars().all())


class DecisionRepository:
    """Append-only, tenant-scoped repository for deterministic policy decisions."""

    def __init__(self, session: Session) -> None:
        self._session = session

    def create_decision(
        self,
        *,
        tenant_id: uuid.UUID,
        component_id: uuid.UUID,
        assessment_id: uuid.UUID,
        verdict: str,
        rule_id: str,
        reason: str,
        evidence_refs: list[Any],
    ) -> DecisionModel:
        """Append a decision after verifying tenant + component + assessment ownership."""
        assessment = self._session.execute(
            select(AssessmentModel).where(
                AssessmentModel.tenant_id == tenant_id,
                AssessmentModel.component_id == component_id,
                AssessmentModel.id == assessment_id,
            )
        ).scalar_one_or_none()
        if assessment is None:
            raise RepositoryError("Assessment not found for this tenant and component.")

        decision = DecisionModel(
            tenant_id=tenant_id,
            component_id=component_id,
            assessment_id=assessment_id,
            verdict=verdict,
            rule_id=rule_id,
            reason=reason,
            evidence_refs=evidence_refs,
        )
        self._session.add(decision)
        self._session.flush()
        return decision

    def get_decision(
        self,
        *,
        tenant_id: uuid.UUID,
        decision_id: uuid.UUID,
    ) -> DecisionModel | None:
        """Fetch a decision only if it belongs to tenant_id."""
        stmt = select(DecisionModel).where(
            DecisionModel.tenant_id == tenant_id,
            DecisionModel.id == decision_id,
        )
        return self._session.execute(stmt).scalar_one_or_none()

    def list_for_assessment(
        self,
        *,
        tenant_id: uuid.UUID,
        assessment_id: uuid.UUID,
    ) -> list[DecisionModel]:
        """List decisions for an assessment within tenant_id."""
        stmt = (
            select(DecisionModel)
            .where(
                DecisionModel.tenant_id == tenant_id,
                DecisionModel.assessment_id == assessment_id,
            )
            .order_by(DecisionModel.created_at.asc())
        )
        return list(self._session.execute(stmt).scalars().all())


class MaterialChangeRepository:
    """Append-only, tenant-scoped repository for material change records."""

    def __init__(self, session: Session) -> None:
        self._session = session

    def create_material_change(
        self,
        *,
        tenant_id: uuid.UUID,
        component_id: uuid.UUID,
        assessment_id: uuid.UUID,
        materiality: str,
        reassessment_scope: str,
        changes: list[Any],
    ) -> MaterialChangeModel:
        """Append a material change record after verifying parent ownership."""
        assessment = self._session.execute(
            select(AssessmentModel).where(
                AssessmentModel.tenant_id == tenant_id,
                AssessmentModel.component_id == component_id,
                AssessmentModel.id == assessment_id,
            )
        ).scalar_one_or_none()
        if assessment is None:
            raise RepositoryError("Assessment not found for this tenant and component.")

        mc = MaterialChangeModel(
            tenant_id=tenant_id,
            component_id=component_id,
            assessment_id=assessment_id,
            materiality=materiality,
            reassessment_scope=reassessment_scope,
            changes=changes,
        )
        self._session.add(mc)
        self._session.flush()
        return mc

    def get_material_change(
        self,
        *,
        tenant_id: uuid.UUID,
        material_change_id: uuid.UUID,
    ) -> MaterialChangeModel | None:
        """Fetch a material change only if it belongs to tenant_id."""
        stmt = select(MaterialChangeModel).where(
            MaterialChangeModel.tenant_id == tenant_id,
            MaterialChangeModel.id == material_change_id,
        )
        return self._session.execute(stmt).scalar_one_or_none()

    def list_for_assessment(
        self,
        *,
        tenant_id: uuid.UUID,
        assessment_id: uuid.UUID,
    ) -> list[MaterialChangeModel]:
        """List material changes for an assessment within tenant_id."""
        stmt = (
            select(MaterialChangeModel)
            .where(
                MaterialChangeModel.tenant_id == tenant_id,
                MaterialChangeModel.assessment_id == assessment_id,
            )
            .order_by(MaterialChangeModel.created_at.asc())
        )
        return list(self._session.execute(stmt).scalars().all())

    def list_for_component(
        self,
        *,
        tenant_id: uuid.UUID,
        component_id: uuid.UUID,
    ) -> list[MaterialChangeModel]:
        """List material changes for a component within tenant_id."""
        stmt = (
            select(MaterialChangeModel)
            .where(
                MaterialChangeModel.tenant_id == tenant_id,
                MaterialChangeModel.component_id == component_id,
            )
            .order_by(MaterialChangeModel.created_at.asc())
        )
        return list(self._session.execute(stmt).scalars().all())
