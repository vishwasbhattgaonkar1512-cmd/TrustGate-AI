"""PostgreSQL 16 integration tests for Phase 9.3 Review and Audit services."""

import uuid

import pytest
from fastapi import HTTPException
from sqlalchemy import func, select
from sqlalchemy.orm import sessionmaker

from tests.integration.test_postgres_persistence import pg_engine  # noqa: F401
from trustgate.core.identity import ComponentType
from trustgate.persistence.models_db import (
    AuditEventModel,
    BaselineModel,
    DecisionModel,
    DomainEventModel,
)
from trustgate.persistence.repositories import TenantRepository, UserRepository
from trustgate.services.audit_service import list_audit_events
from trustgate.services.component_service import RegisterComponentRequest, register_component
from trustgate.services.review_service import (
    ReviewDecisionRequest,
    list_reviews,
    submit_review_decision,
)

pytestmark = pytest.mark.integration


def test_pg_review_approve_atomic_baseline_audit_outbox(pg_engine) -> None:  # noqa: F811
    SessionLocal = sessionmaker(bind=pg_engine, expire_on_commit=False)
    with SessionLocal.begin() as s:
        t = TenantRepository(s).create_tenant(
            slug=f"p93-{uuid.uuid4().hex[:8]}", name="P93 Tenant"
        )
        dev = UserRepository(s).create_user(
            tenant_id=t.id, email=f"d-{uuid.uuid4().hex[:8]}@t.io", role="developer"
        )
        rev = UserRepository(s).create_user(
            tenant_id=t.id, email=f"r-{uuid.uuid4().hex[:8]}@t.io", role="reviewer"
        )
        tid, dev_id, rev_id = t.id, dev.id, rev.id

    with SessionLocal.begin() as s:
        reg = register_component(
            session=s,
            tenant_id=tid,
            actor_id=dev_id,
            req=RegisterComponentRequest(
                component_type=ComponentType.PYPI_PACKAGE, source="fastapi"
            ),
        )

    req = ReviewDecisionRequest(decision="APPROVE", reason="Verified")
    with SessionLocal.begin() as s:
        res1 = submit_review_decision(
            session=s,
            tenant_id=tid,
            actor_id=rev_id,
            review_id=reg.assessment_id,
            req=req,
            idempotency_key="dec-1",
        )
        res2 = submit_review_decision(
            session=s,
            tenant_id=tid,
            actor_id=rev_id,
            review_id=reg.assessment_id,
            req=req,
            idempotency_key="dec-1",
        )
        assert res1 == res2
        assert res1.baseline_id is not None

    with SessionLocal() as s:
        assert s.scalar(select(func.count()).where(DecisionModel.tenant_id == tid)) == 1
        assert (
            s.scalar(
                select(func.count()).where(
                    BaselineModel.tenant_id == tid, BaselineModel.is_active.is_(True)
                )
            )
            == 1
        )
        assert s.scalar(select(func.count()).where(AuditEventModel.tenant_id == tid)) == 2
        assert s.scalar(select(func.count()).where(DomainEventModel.tenant_id == tid)) == 2
        events = list_audit_events(session=s, tenant_id=tid)
        assert [e["seq"] for e in events] == [1, 2]
        assert events[1]["prev_hash"] == events[0]["event_hash"]


def test_pg_review_decision_rollback_and_conflict(pg_engine) -> None:  # noqa: F811
    SessionLocal = sessionmaker(bind=pg_engine, expire_on_commit=False)
    with SessionLocal.begin() as s:
        t1 = TenantRepository(s).create_tenant(slug=f"p93a-{uuid.uuid4().hex[:8]}", name="A")
        t2 = TenantRepository(s).create_tenant(slug=f"p93b-{uuid.uuid4().hex[:8]}", name="B")
        u1 = UserRepository(s).create_user(
            tenant_id=t1.id, email=f"u1-{uuid.uuid4().hex[:8]}@t.io", role="reviewer"
        )
        u2 = UserRepository(s).create_user(
            tenant_id=t2.id, email=f"u2-{uuid.uuid4().hex[:8]}@t.io", role="reviewer"
        )
        t1_id, t2_id, u1_id, u2_id = t1.id, t2.id, u1.id, u2.id

    with SessionLocal.begin() as s:
        reg = register_component(
            session=s,
            tenant_id=t1_id,
            actor_id=u1_id,
            req=RegisterComponentRequest(
                component_type=ComponentType.PYPI_PACKAGE, source="httpx"
            ),
        )

    with pytest.raises(RuntimeError, match="abort"):
        with SessionLocal.begin() as s:
            submit_review_decision(
                session=s,
                tenant_id=t1_id,
                actor_id=u1_id,
                review_id=reg.assessment_id,
                req=ReviewDecisionRequest(decision="APPROVE", reason="ok"),
            )
            raise RuntimeError("abort")

    with SessionLocal() as s:
        assert s.scalar(select(func.count()).where(DecisionModel.tenant_id == t1_id)) == 0
        assert s.scalar(select(func.count()).where(BaselineModel.tenant_id == t1_id)) == 0
        assert list_reviews(session=s, tenant_id=t2_id) == []
        with pytest.raises(HTTPException) as exc:
            submit_review_decision(
                session=s,
                tenant_id=t2_id,
                actor_id=u2_id,
                review_id=reg.assessment_id,
                req=ReviewDecisionRequest(decision="APPROVE", reason="cross-tenant"),
            )
        assert exc.value.status_code == 404
