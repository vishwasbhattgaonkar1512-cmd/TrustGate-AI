"""Component, Passport, Change, Reassessment, and Assessment API routes."""

import uuid
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Header, status
from sqlalchemy.orm import Session

from trustgate.api.deps import get_current_principal
from trustgate.api.routes.auth import get_db_session
from trustgate.security.auth import AuthenticatedPrincipal
from trustgate.services.component_service import (
    DetectComponentRequest,
    DetectComponentResponse,
    RegisterComponentRequest,
    RegisterComponentResponse,
    detect_component,
    get_assessment_detail,
    list_component_changes,
    list_components,
    reassess_component,
    register_component,
)
from trustgate.services.passport_service import get_component_passport
from trustgate.services.replay_service import get_assessment_replay

components_router = APIRouter(prefix="/api/components", tags=["components"])
assessments_router = APIRouter(prefix="/api/assessments", tags=["assessments"])


@components_router.post("/detect", response_model=DetectComponentResponse)
def detect(
    body: DetectComponentRequest,
    principal: Annotated[AuthenticatedPrincipal, Depends(get_current_principal)],
) -> DetectComponentResponse:
    """Statically detect and normalize component metadata."""
    return detect_component(tenant_id=principal.tenant_id, req=body)


@components_router.post(
    "",
    response_model=RegisterComponentResponse,
    status_code=status.HTTP_202_ACCEPTED,
)
def register(
    body: RegisterComponentRequest,
    principal: Annotated[AuthenticatedPrincipal, Depends(get_current_principal)],
    session: Annotated[Session, Depends(get_db_session, scope="function")],
    idempotency_key: Annotated[str | None, Header(alias="Idempotency-Key")] = None,
) -> RegisterComponentResponse:
    """Register a component and queue an assessment (HTTP 202)."""
    return register_component(
        session=session,
        tenant_id=principal.tenant_id,
        actor_id=principal.user_id,
        req=body,
        idempotency_key=idempotency_key,
    )


@components_router.get("")
def list_all(
    principal: Annotated[AuthenticatedPrincipal, Depends(get_current_principal)],
    session: Annotated[Session, Depends(get_db_session, scope="function")],
) -> list[dict[str, Any]]:
    """List components for the authenticated tenant."""
    return list_components(session=session, tenant_id=principal.tenant_id)


@components_router.get("/{component_id}/passport")
def passport(
    component_id: uuid.UUID,
    principal: Annotated[AuthenticatedPrincipal, Depends(get_current_principal)],
    session: Annotated[Session, Depends(get_db_session, scope="function")],
) -> dict[str, Any]:
    """Retrieve the Trust Passport for a tenant-owned component."""
    return get_component_passport(
        session=session, tenant_id=principal.tenant_id, component_id=component_id
    )


@components_router.get("/{component_id}/changes")
def changes(
    component_id: uuid.UUID,
    principal: Annotated[AuthenticatedPrincipal, Depends(get_current_principal)],
    session: Annotated[Session, Depends(get_db_session, scope="function")],
) -> list[dict[str, Any]]:
    """Retrieve material change history for a tenant-owned component."""
    return list_component_changes(
        session=session, tenant_id=principal.tenant_id, component_id=component_id
    )


@components_router.post("/{component_id}/reassess", status_code=status.HTTP_202_ACCEPTED)
def reassess(
    component_id: uuid.UUID,
    principal: Annotated[AuthenticatedPrincipal, Depends(get_current_principal)],
    session: Annotated[Session, Depends(get_db_session, scope="function")],
) -> dict[str, Any]:
    """Queue a reassessment for a tenant-owned component."""
    return reassess_component(
        session=session,
        tenant_id=principal.tenant_id,
        component_id=component_id,
        actor_id=principal.user_id,
    )


@assessments_router.get("/{assessment_id}")
def get_assessment(
    assessment_id: uuid.UUID,
    principal: Annotated[AuthenticatedPrincipal, Depends(get_current_principal)],
    session: Annotated[Session, Depends(get_db_session, scope="function")],
) -> dict[str, Any]:
    """Retrieve a tenant-scoped assessment with evidence and decisions."""
    return get_assessment_detail(
        session=session, tenant_id=principal.tenant_id, assessment_id=assessment_id
    )


@assessments_router.get("/{assessment_id}/replay")
def replay_assessment(
    assessment_id: uuid.UUID,
    principal: Annotated[AuthenticatedPrincipal, Depends(get_current_principal)],
    session: Annotated[Session, Depends(get_db_session, scope="function")],
) -> dict[str, Any]:
    """Retrieve read-only historical trust decision replay."""
    return get_assessment_replay(
        session=session, tenant_id=principal.tenant_id, assessment_id=assessment_id
    )


overview_router = APIRouter(prefix="/api", tags=["overview"])


@overview_router.get("/overview")
def get_overview_summary(
    principal: Annotated[AuthenticatedPrincipal, Depends(get_current_principal)],
    session: Annotated[Session, Depends(get_db_session, scope="function")],
) -> dict[str, Any]:
    """Return tenant-scoped component decision counts and recent decisions."""
    from sqlalchemy import select

    from trustgate.persistence.models_db import ComponentModel, DecisionModel

    comps = (
        session.execute(
            select(ComponentModel).where(ComponentModel.tenant_id == principal.tenant_id)
        )
        .scalars()
        .all()
    )
    comp_by_id = {c.id: c for c in comps}

    decisions = (
        session.execute(
            select(DecisionModel)
            .where(DecisionModel.tenant_id == principal.tenant_id)
            .order_by(DecisionModel.created_at.desc(), DecisionModel.id.desc())
        )
        .scalars()
        .all()
    )

    latest_by_comp: dict[uuid.UUID, DecisionModel] = {}
    for d in decisions:
        if d.component_id not in latest_by_comp:
            latest_by_comp[d.component_id] = d

    allowed_count = sum(1 for d in latest_by_comp.values() if d.verdict == "ALLOW")
    needs_review_count = sum(1 for d in latest_by_comp.values() if d.verdict == "REVIEW")
    blocked_count = sum(1 for d in latest_by_comp.values() if d.verdict == "BLOCK")
    total_components = len(comps)
    unassessed_count = max(
        0, total_components - (allowed_count + needs_review_count + blocked_count)
    )

    recent_decisions = []
    for d in decisions[:10]:
        comp = comp_by_id.get(d.component_id)
        recent_decisions.append(
            {
                "decision_id": str(d.id),
                "component_id": str(d.component_id),
                "component_name": comp.display_source if comp else str(d.component_id),
                "component_type": comp.component_type if comp else "UNKNOWN",
                "verdict": d.verdict,
                "rule_id": d.rule_id,
                "reason": d.reason,
                "assessment_id": str(d.assessment_id),
                "created_at": d.created_at.isoformat(),
            }
        )

    return {
        "total_components": total_components,
        "allowed_count": allowed_count,
        "needs_review_count": needs_review_count,
        "blocked_count": blocked_count,
        "unassessed_count": unassessed_count,
        "recent_decisions": recent_decisions,
    }
