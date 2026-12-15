"""Trust Passport service for components."""

import uuid
from typing import Any

from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from trustgate.persistence.repositories import (
    AssessmentRepository,
    BaselineRepository,
    ComponentRepository,
    DecisionRepository,
)


def get_component_passport(
    *,
    session: Session,
    tenant_id: uuid.UUID,
    component_id: uuid.UUID,
) -> dict[str, Any]:
    """Assemble the Trust Passport from persisted component, baseline, and assessment data."""
    comp = ComponentRepository(session).get_component(
        tenant_id=tenant_id,
        component_id=component_id,
    )
    if comp is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Component not found.")

    active_baseline = BaselineRepository(session).get_active_baseline(
        tenant_id=tenant_id, component_id=component_id
    )
    assessments = AssessmentRepository(session).list_assessments(
        tenant_id=tenant_id, component_id=component_id
    )
    latest_assess = assessments[-1] if assessments else None
    latest_decision = None
    if latest_assess is not None:
        decs = DecisionRepository(session).list_for_assessment(
            tenant_id=tenant_id, assessment_id=latest_assess.id
        )
        latest_decision = decs[-1] if decs else None

    return {
        "component": {
            "id": str(comp.id),
            "component_key": comp.component_key,
            "component_type": comp.component_type,
            "display_source": comp.display_source,
        },
        "active_baseline": (
            {
                "id": str(active_baseline.id),
                "component_version_id": str(active_baseline.component_version_id),
                "fingerprint": active_baseline.fingerprint,
            }
            if active_baseline is not None
            else None
        ),
        "latest_assessment": (
            {
                "id": str(latest_assess.id),
                "status": latest_assess.status,
                "stage": latest_assess.stage,
                "verdict": latest_decision.verdict if latest_decision else None,
            }
            if latest_assess is not None
            else None
        ),
    }
