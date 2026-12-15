"""PostgreSQL 16 integration test for Phase 12.5A idempotent demo seed."""

import uuid

import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import sessionmaker

from tests.integration.test_postgres_persistence import pg_engine  # noqa: F401
from trustgate.cli.seed_demo import DEMO_TENANT_SLUG, seed_github_mcp_demo
from trustgate.persistence.models_db import (
    BaselineModel,
    ComponentModel,
    ComponentVersionModel,
    TenantModel,
)
from trustgate.persistence.repositories import TenantRepository

pytestmark = pytest.mark.integration


def test_pg_demo_seed_idempotent_and_isolated(pg_engine) -> None:  # noqa: F811
    SessionLocal = sessionmaker(bind=pg_engine, expire_on_commit=False)
    with SessionLocal.begin() as s:
        other = TenantRepository(s).create_tenant(
            slug=f"unrelated-{uuid.uuid4().hex[:8]}", name="Unrelated"
        )
        other_id = other.id

    with SessionLocal.begin() as s:
        r1 = seed_github_mcp_demo(s)
    with SessionLocal.begin() as s:
        r2 = seed_github_mcp_demo(s)

    assert r1 == r2
    demo_tid = uuid.UUID(r1["tenant_id"])

    with SessionLocal() as s:
        assert s.scalar(select(func.count()).where(TenantModel.slug == DEMO_TENANT_SLUG)) == 1
        assert s.scalar(select(func.count()).where(ComponentModel.tenant_id == demo_tid)) == 1
        assert (
            s.scalar(select(func.count()).where(ComponentVersionModel.tenant_id == demo_tid)) == 2
        )
        assert (
            s.scalar(
                select(func.count()).where(
                    BaselineModel.tenant_id == demo_tid, BaselineModel.is_active.is_(True)
                )
            )
            == 1
        )
        assert s.scalar(select(func.count()).where(ComponentModel.tenant_id == other_id)) == 0
