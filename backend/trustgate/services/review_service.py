"""Review listing and human-in-the-loop review decision services."""

import uuid
from typing import Annotated, Any, Literal

from fastapi import HTTPException, status
from pydantic import BaseModel, ConfigDict, StringConstraints
from sqlalchemy import select
from sqlalchemy.orm import Session

from trustgate.core.canonical import canonicalise_bytes
from trustgate.core.fingerprint import hash_canonical_bytes
from trustgate.persistence.models_db import ComponentVersionModel
from trustgate.persistence.repositories import (
    AssessmentRepository,
    AuditEventRepository,
    BaselineRepository,
    DecisionRepository,
    DomainEventRepository,
    IdempotencyRepository,
)
from trustgate.security.redaction import redact_secrets


class ReviewDecisionRequest(BaseModel):
    """Human reviewer/admin decision request."""

    model_config = ConfigDict(extra="forbid")

    decision: Literal["APPROVE", "REJECT"]
    reason: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1)]


class ReviewDecisionResponse(BaseModel):
    """Result of an authorized review decision."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    review_id: uuid.UUID
    decision_id: uuid.UUID
    decision: str
    baseline_id: uuid.UUID | None = None
    status: str


def list_reviews(*, session: Session, tenant_id: uuid.UUID) -> list[dict[str, Any]]:
    """List tenant-scoped assessments/reviews."""
    rows = AssessmentRepository(session).list_assessments(tenant_id=tenant_id)
    return [
        {
            "id": str(r.id),
            "component_id": str(r.component_id),
            "component_version_id": str(r.component_version_id),
            "status": r.status,
            "stage": r.stage,
        }
        for r in rows
    ]


def submit_review_decision(
    *,
    session: Session,
    tenant_id: uuid.UUID,
    actor_id: uuid.UUID,
    review_id: uuid.UUID,
    req: ReviewDecisionRequest,
    idempotency_key: str | None = None,
) -> ReviewDecisionResponse:
    """Atomically record a human review decision, audit event, outbox, and optional baseline."""
    endpoint = f"/api/reviews/{review_id}/decision"
    req_hash = hash_canonical_bytes(
        canonicalise_bytes(redact_secrets(req.model_dump(mode="json")))
    ).digest

    if idempotency_key:
        idem_repo = IdempotencyRepository(session)
        rec, created = idem_repo.reserve_key(
            tenant_id=tenant_id,
            key=idempotency_key,
            endpoint=endpoint,
            request_hash=req_hash,
        )
        if not created and rec.response_body is not None:
            return ReviewDecisionResponse(**rec.response_body)

    assess = AssessmentRepository(session).get_assessment(
        tenant_id=tenant_id, assessment_id=review_id
    )
    if assess is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Review not found.")

    dec_repo = DecisionRepository(session)
    existing = dec_repo.list_for_assessment(tenant_id=tenant_id, assessment_id=assess.id)
    if any(d.rule_id.startswith("HUMAN_REVIEW_") for d in existing):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Review decision already recorded.",
        )

    verdict = "ALLOW" if req.decision == "APPROVE" else "BLOCK"
    dec = dec_repo.create_decision(
        tenant_id=tenant_id,
        component_id=assess.component_id,
        assessment_id=assess.id,
        verdict=verdict,
        rule_id=f"HUMAN_REVIEW_{req.decision}",
        reason=req.reason,
        evidence_refs=[],
    )

    baseline_id: uuid.UUID | None = None
    if req.decision == "APPROVE":
        ver = session.execute(
            select(ComponentVersionModel).where(
                ComponentVersionModel.tenant_id == tenant_id,
                ComponentVersionModel.id == assess.component_version_id,
            )
        ).scalar_one_or_none()
        if ver is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Component version not found.",
            )
        baseline = BaselineRepository(session).approve_and_activate_baseline(
            tenant_id=tenant_id,
            component_id=assess.component_id,
            component_version_id=ver.id,
            decision_id=dec.id,
            approved_by=actor_id,
            fingerprint=ver.fingerprint,
        )
        baseline_id = baseline.id

    AuditEventRepository(session).append_event(
        tenant_id=tenant_id,
        event_type=f"review.{req.decision.lower()}",
        actor_id=actor_id,
        payload={
            "review_id": str(assess.id),
            "decision_id": str(dec.id),
            "decision": req.decision,
            "baseline_id": str(baseline_id) if baseline_id else None,
        },
    )
    DomainEventRepository(session).enqueue_event(
        tenant_id=tenant_id,
        event_type="review.decided",
        aggregate_type="assessment",
        aggregate_id=assess.id,
        payload={
            "review_id": str(assess.id),
            "decision_id": str(dec.id),
            "decision": req.decision,
            "baseline_id": str(baseline_id) if baseline_id else None,
        },
    )

    resp = ReviewDecisionResponse(
        review_id=assess.id,
        decision_id=dec.id,
        decision=req.decision,
        baseline_id=baseline_id,
        status=req.decision,
    )
    if idempotency_key:
        IdempotencyRepository(session).store_response(
            tenant_id=tenant_id,
            key=idempotency_key,
            endpoint=endpoint,
            response_status=status.HTTP_200_OK,
            response_body=resp.model_dump(mode="json"),
        )
    return resp
