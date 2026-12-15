"""PostgreSQL 16 integration tests for Phase 9.2 component & assessment services."""

import uuid

import pytest
from fastapi import HTTPException
from sqlalchemy import func, select
from sqlalchemy.orm import sessionmaker

from tests.integration.test_postgres_persistence import pg_engine  # noqa: F401
from trustgate.core.identity import ComponentType
from trustgate.persistence.models_db import (
    AssessmentModel,
    AuditEventModel,
    ComponentModel,
    ComponentVersionModel,
    DomainEventModel,
    JobModel,
)
from trustgate.persistence.repositories import TenantRepository, UserRepository
from trustgate.services.component_service import (
    RegisterComponentRequest,
    get_assessment_detail,
    list_components,
    reassess_component,
    register_component,
)
from trustgate.services.passport_service import get_component_passport

pytestmark = pytest.mark.integration


def test_pg_register_component_atomic_and_idempotent(pg_engine) -> None:  # noqa: F811
    pg_session_factory = sessionmaker(bind=pg_engine, expire_on_commit=False)
    with pg_session_factory.begin() as s:
        tenant = TenantRepository(s).create_tenant(
            slug=f"p92-{uuid.uuid4().hex[:8]}", name="P92 Tenant"
        )
        user = UserRepository(s).create_user(
            tenant_id=tenant.id, email=f"u-{uuid.uuid4().hex[:8]}@t.io", role="developer"
        )
        tid, uid = tenant.id, user.id

    req = RegisterComponentRequest(
        component_type=ComponentType.PYPI_PACKAGE,
        source="FastAPI",
        submitted_version="0.115.0",
    )
    with pg_session_factory.begin() as s:
        r1 = register_component(
            session=s, tenant_id=tid, actor_id=uid, req=req, idempotency_key="k-1"
        )
        r2 = register_component(
            session=s, tenant_id=tid, actor_id=uid, req=req, idempotency_key="k-1"
        )
        assert r1 == r2

    with pg_session_factory() as s:
        assert s.scalar(select(func.count()).where(ComponentModel.tenant_id == tid)) == 1
        assert s.scalar(select(func.count()).where(ComponentVersionModel.tenant_id == tid)) == 1
        assert s.scalar(select(func.count()).where(AssessmentModel.tenant_id == tid)) == 1
        assert s.scalar(select(func.count()).where(JobModel.tenant_id == tid)) == 1
        assert s.scalar(select(func.count()).where(DomainEventModel.tenant_id == tid)) == 1
        assert s.scalar(select(func.count()).where(AuditEventModel.tenant_id == tid)) == 1


def test_pg_register_component_rollback_on_failure(pg_engine) -> None:  # noqa: F811
    pg_session_factory = sessionmaker(bind=pg_engine, expire_on_commit=False)
    with pg_session_factory.begin() as s:
        tenant = TenantRepository(s).create_tenant(
            slug=f"p92rb-{uuid.uuid4().hex[:8]}", name="P92 RB"
        )
        user = UserRepository(s).create_user(
            tenant_id=tenant.id, email=f"rb-{uuid.uuid4().hex[:8]}@t.io", role="developer"
        )
        tid, uid = tenant.id, user.id

    req = RegisterComponentRequest(
        component_type=ComponentType.PYPI_PACKAGE,
        source="httpx",
        submitted_version="0.27.0",
    )
    with pytest.raises(RuntimeError, match="boom"):
        with pg_session_factory.begin() as s:
            register_component(session=s, tenant_id=tid, actor_id=uid, req=req)
            raise RuntimeError("boom")

    with pg_session_factory() as s:
        assert s.scalar(select(func.count()).where(ComponentModel.tenant_id == tid)) == 0
        assert s.scalar(select(func.count()).where(AssessmentModel.tenant_id == tid)) == 0
        assert s.scalar(select(func.count()).where(JobModel.tenant_id == tid)) == 0


def test_pg_tenant_isolation_and_reassess(pg_engine) -> None:  # noqa: F811
    pg_session_factory = sessionmaker(bind=pg_engine, expire_on_commit=False)
    with pg_session_factory.begin() as s:
        t1 = TenantRepository(s).create_tenant(slug=f"t1-{uuid.uuid4().hex[:8]}", name="T1")
        u1 = UserRepository(s).create_user(
            tenant_id=t1.id, email=f"u1-{uuid.uuid4().hex[:8]}@t.io", role="developer"
        )
        t2 = TenantRepository(s).create_tenant(slug=f"t2-{uuid.uuid4().hex[:8]}", name="T2")
        u2 = UserRepository(s).create_user(
            tenant_id=t2.id, email=f"u2-{uuid.uuid4().hex[:8]}@t.io", role="developer"
        )
        t1_id, u1_id, t2_id, u2_id = t1.id, u1.id, t2.id, u2.id

    with pg_session_factory.begin() as s:
        reg = register_component(
            session=s,
            tenant_id=t1_id,
            actor_id=u1_id,
            req=RegisterComponentRequest(
                component_type=ComponentType.PYPI_PACKAGE, source="pydantic"
            ),
        )

    with pg_session_factory() as s:
        assert len(list_components(session=s, tenant_id=t1_id)) == 1
        assert list_components(session=s, tenant_id=t2_id) == []
        with pytest.raises(HTTPException) as exc1:
            get_component_passport(session=s, tenant_id=t2_id, component_id=reg.component_id)
        assert exc1.value.status_code == 404
        with pytest.raises(HTTPException) as exc2:
            get_assessment_detail(session=s, tenant_id=t2_id, assessment_id=reg.assessment_id)
        assert exc2.value.status_code == 404
        with pytest.raises(HTTPException) as exc3:
            reassess_component(
                session=s, tenant_id=t2_id, component_id=reg.component_id, actor_id=u2_id
            )
        assert exc3.value.status_code == 404
