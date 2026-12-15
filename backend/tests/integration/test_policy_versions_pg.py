"""PostgreSQL 16 integration tests for Phase 12.7 policy_versions and replay."""

import uuid

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import sessionmaker

from tests.integration.test_postgres_persistence import pg_engine  # noqa: F401
from trustgate.persistence.models_db import AssessmentModel, PolicyVersionModel
from trustgate.persistence.repositories import (
    ComponentRepository,
    ComponentVersionRepository,
    TenantRepository,
)
from trustgate.services.replay_service import get_assessment_replay

pytestmark = pytest.mark.integration


def test_pg_policy_versions_immutability_and_tenant_scope(pg_engine) -> None:  # noqa: F811
    SessionLocal = sessionmaker(bind=pg_engine, expire_on_commit=False)
    with SessionLocal.begin() as s:
        t1 = TenantRepository(s).create_tenant(slug=f"p127a-{uuid.uuid4().hex[:8]}", name="T1")
        t2 = TenantRepository(s).create_tenant(slug=f"p127b-{uuid.uuid4().hex[:8]}", name="T2")
        c1, _ = ComponentRepository(s).get_or_create_component(
            tenant_id=t1.id,
            component_key=uuid.uuid4().hex * 2,
            component_type="MCP_SERVER",
            display_source="github-mcp",
        )
        v1, _ = ComponentVersionRepository(s).create_version(
            tenant_id=t1.id,
            component_id=c1.id,
            fingerprint="a" * 64,
            canonical_version="1.0.0",
            snapshot={},
        )
        sys_pol = PolicyVersionModel(
            policy_key="core",
            version_tag=f"v-{uuid.uuid4().hex[:6]}",
            policy_scope="system",
            tenant_id=None,
            ruleset_hash="1" * 64,
            ruleset_snapshot={"rules": []},
            canonical_version="1.0.0",
            evaluator_version="1.0.0",
            evaluator_build_hash="2" * 64,
        )
        t2_pol = PolicyVersionModel(
            policy_key="tenant-core",
            version_tag=f"v-{uuid.uuid4().hex[:6]}",
            policy_scope="tenant",
            tenant_id=t2.id,
            ruleset_hash="3" * 64,
            ruleset_snapshot={"rules": []},
            canonical_version="1.0.0",
            evaluator_version="1.0.0",
            evaluator_build_hash="4" * 64,
        )
        s.add(sys_pol)
        s.add(t2_pol)
        s.flush()
        t1_id, c1_id, v1_id = t1.id, c1.id, v1.id
        sys_pol_id, t2_pol_id = sys_pol.id, t2_pol.id

    # System policy allowed for tenant assessment
    with SessionLocal.begin() as s:
        a1 = AssessmentModel(
            tenant_id=t1_id,
            component_id=c1_id,
            component_version_id=v1_id,
            policy_version_id=sys_pol_id,
            status="COMPLETED",
            stage="FINALIZED",
        )
        s.add(a1)
        s.flush()
        a1_id = a1.id

    # Cross-tenant policy reference rejected by trigger
    with pytest.raises(DBAPIError):
        with SessionLocal.begin() as s:
            s.add(
                AssessmentModel(
                    tenant_id=t1_id,
                    component_id=c1_id,
                    component_version_id=v1_id,
                    policy_version_id=t2_pol_id,
                    status="COMPLETED",
                    stage="FINALIZED",
                )
            )

    # UPDATE / DELETE / TRUNCATE on policy_versions rejected
    with pytest.raises(DBAPIError):
        with SessionLocal.begin() as s:
            s.execute(
                text("UPDATE policy_versions SET version_tag = 'x' WHERE id = :pid"),
                {"pid": sys_pol_id},
            )
    with pytest.raises(DBAPIError):
        with SessionLocal.begin() as s:
            s.execute(text("DELETE FROM policy_versions WHERE id = :pid"), {"pid": sys_pol_id})
    with pytest.raises(DBAPIError):
        with SessionLocal.begin() as s:
            s.execute(text("TRUNCATE TABLE policy_versions"))

    with SessionLocal() as s:
        rep = get_assessment_replay(session=s, tenant_id=t1_id, assessment_id=a1_id)
        assert rep["mode"] == "replay"
        assert rep["policy_replay_status"] == "VERSIONED"
        assert rep["historical_result"]["policy_version"]["id"] == str(sys_pol_id)
