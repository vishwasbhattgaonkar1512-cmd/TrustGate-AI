"""Tamper-evident audit history API routes."""

from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from trustgate.api.deps import get_current_principal
from trustgate.api.routes.auth import get_db_session
from trustgate.security.auth import AuthenticatedPrincipal
from trustgate.services.audit_service import list_audit_events

router = APIRouter(prefix="/api/audit", tags=["audit"])


@router.get("")
def get_audit_events(
    principal: Annotated[AuthenticatedPrincipal, Depends(get_current_principal)],
    session: Annotated[Session, Depends(get_db_session, scope="function")],
    after_seq: Annotated[int, Query(ge=0)] = 0,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
) -> list[dict[str, Any]]:
    """List tenant-scoped tamper-evident audit events."""
    return list_audit_events(
        session=session,
        tenant_id=principal.tenant_id,
        after_seq=after_seq,
        limit=limit,
    )
