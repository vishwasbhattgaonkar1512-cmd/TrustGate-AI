"""Idempotent demo seed for the dedicated demo-trustgate tenant."""

import uuid
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from trustgate.core.identity import ComponentType
from trustgate.fixtures.github_mcp_demo import (
    GITHUB_MCP_CONFIG,
    GITHUB_MCP_MANIFEST_V141,
    GITHUB_MCP_MANIFEST_V142,
    GITHUB_MCP_SOURCE,
)
from trustgate.persistence.models_db import TenantModel, UserModel
from trustgate.persistence.repositories import (
    BaselineRepository,
    TenantRepository,
    UserRepository,
)
from trustgate.services.component_service import RegisterComponentRequest, register_component
from trustgate.services.review_service import ReviewDecisionRequest, submit_review_decision

DEMO_TENANT_SLUG = "demo-trustgate"
DEMO_TENANT_NAME = "TrustGate Demo"


def _get_or_create_demo_tenant(session: Session) -> TenantModel:
    existing = session.execute(
        select(TenantModel).where(TenantModel.slug == DEMO_TENANT_SLUG)
    ).scalar_one_or_none()
    if existing is not None:
        return existing
    return TenantRepository(session).create_tenant(slug=DEMO_TENANT_SLUG, name=DEMO_TENANT_NAME)


def _get_or_create_demo_user(
    session: Session, *, tenant_id: uuid.UUID, email: str, role: str
) -> UserModel:
    existing = session.execute(
        select(UserModel).where(UserModel.tenant_id == tenant_id, UserModel.email == email)
    ).scalar_one_or_none()
    if existing is not None:
        return existing
    return UserRepository(session).create_user(tenant_id=tenant_id, email=email, role=role)


def seed_github_mcp_demo(session: Session) -> dict[str, Any]:
    """Idempotently seed demo-trustgate with github-mcp v1.4.1 (approved) and v1.4.2."""
    tenant = _get_or_create_demo_tenant(session)
    dev = _get_or_create_demo_user(
        session, tenant_id=tenant.id, email="dev@demo-trustgate.local", role="developer"
    )
    rev = _get_or_create_demo_user(
        session, tenant_id=tenant.id, email="reviewer@demo-trustgate.local", role="reviewer"
    )

    reg1 = register_component(
        session=session,
        tenant_id=tenant.id,
        actor_id=dev.id,
        req=RegisterComponentRequest(
            component_type=ComponentType.MCP_SERVER,
            source=GITHUB_MCP_SOURCE,
            submitted_version="1.4.1",
            mcp_config=GITHUB_MCP_CONFIG,
            mcp_manifest=GITHUB_MCP_MANIFEST_V141,
        ),
        idempotency_key="demo-github-mcp-1.4.1",
    )

    active_bl = BaselineRepository(session).get_active_baseline(
        tenant_id=tenant.id, component_id=reg1.component_id
    )
    if active_bl is None:
        submit_review_decision(
            session=session,
            tenant_id=tenant.id,
            actor_id=rev.id,
            review_id=reg1.assessment_id,
            req=ReviewDecisionRequest(
                decision="APPROVE", reason="Initial 1.4.1 read-only baseline"
            ),
            idempotency_key="demo-approve-1.4.1",
        )

    reg2 = register_component(
        session=session,
        tenant_id=tenant.id,
        actor_id=dev.id,
        req=RegisterComponentRequest(
            component_type=ComponentType.MCP_SERVER,
            source=GITHUB_MCP_SOURCE,
            submitted_version="1.4.2",
            mcp_config=GITHUB_MCP_CONFIG,
            mcp_manifest=GITHUB_MCP_MANIFEST_V142,
        ),
        idempotency_key="demo-github-mcp-1.4.2",
    )

    return {
        "tenant_id": str(tenant.id),
        "component_id": str(reg1.component_id),
        "v141_assessment_id": str(reg1.assessment_id),
        "v142_assessment_id": str(reg2.assessment_id),
    }
