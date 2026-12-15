"""Review queue and human-in-the-loop decision API routes."""

import uuid
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Header
from sqlalchemy.orm import Session

from trustgate.api.deps import require_roles
from trustgate.api.routes.auth import get_db_session
from trustgate.security.auth import AuthenticatedPrincipal, Role
from trustgate.services.review_service import (
    ReviewDecisionRequest,
    ReviewDecisionResponse,
    list_reviews,
    submit_review_decision,
)

router = APIRouter(prefix="/api/reviews", tags=["reviews"])


@router.get("")
def get_reviews(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_roles(Role.REVIEWER, Role.ADMIN))],
    session: Annotated[Session, Depends(get_db_session, scope="function")],
) -> list[dict[str, Any]]:
    """List tenant-scoped reviews (reviewer/admin only)."""
    return list_reviews(session=session, tenant_id=principal.tenant_id)


@router.post("/{review_id}/decision", response_model=ReviewDecisionResponse)
def post_review_decision(
    review_id: uuid.UUID,
    body: ReviewDecisionRequest,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_roles(Role.REVIEWER, Role.ADMIN))],
    session: Annotated[Session, Depends(get_db_session, scope="function")],
    idempotency_key: Annotated[str | None, Header(alias="Idempotency-Key")] = None,
) -> ReviewDecisionResponse:
    """Record an authorized reviewer/admin decision atomically."""
    return submit_review_decision(
        session=session,
        tenant_id=principal.tenant_id,
        actor_id=principal.user_id,
        review_id=review_id,
        req=body,
        idempotency_key=idempotency_key,
    )
