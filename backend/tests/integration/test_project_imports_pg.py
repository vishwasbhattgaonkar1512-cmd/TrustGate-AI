"""PostgreSQL 16 integration tests for Task 11.3 projects, imports, and dependency edges."""

import uuid

import pytest
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import sessionmaker

from tests.integration.test_postgres_persistence import pg_engine  # noqa: F401
from trustgate.persistence.repositories import (
    ComponentRepository,
    ComponentVersionRepository,
    ProjectRepository,
    TenantRepository,
    UserRepository,
)

pytestmark = pytest.mark.integration


def test_pg_project_imports_and_dependency_graph_history(pg_engine) -> None:  # noqa: F811
    SessionLocal = sessionmaker(bind=pg_engine, expire_on_commit=False)
    with SessionLocal.begin() as s:
        t1 = TenantRepository(s).create_tenant(slug=f"p11-{uuid.uuid4().hex[:8]}", name="T1")
        t2 = TenantRepository(s).create_tenant(slug=f"p11b-{uuid.uuid4().hex[:8]}", name="T2")
        u1 = UserRepository(s).create_user(
            tenant_id=t1.id, email=f"u1-{uuid.uuid4().hex[:8]}@t.io", role="developer"
        )
        c1, _ = ComponentRepository(s).get_or_create_component(
            tenant_id=t1.id,
            component_key=uuid.uuid4().hex * 2,
            component_type="NPM_PACKAGE",
            display_source="web",
        )
        c2, _ = ComponentRepository(s).get_or_create_component(
            tenant_id=t1.id,
            component_key=uuid.uuid4().hex * 2,
            component_type="NPM_PACKAGE",
            display_source="express",
        )
        v1, _ = ComponentVersionRepository(s).create_version(
            tenant_id=t1.id,
            component_id=c1.id,
            fingerprint="a" * 64,
            canonical_version="1.0.0",
            snapshot={},
        )
        v2, _ = ComponentVersionRepository(s).create_version(
            tenant_id=t1.id,
            component_id=c2.id,
            fingerprint="b" * 64,
            canonical_version="1.0.0",
            snapshot={},
        )
        t1_id, t2_id, u1_id = t1.id, t2.id, u1.id
        c1_id, c2_id, v1_id, v2_id = c1.id, c2.id, v1.id, v2.id

    with SessionLocal.begin() as s:
        repo = ProjectRepository(s)
        proj = repo.create_project(tenant_id=t1_id, name="Demo", slug="demo")
        imp1 = repo.create_import(
            tenant_id=t1_id, project_id=proj.id, archive_sha256="1" * 64, created_by=u1_id
        )
        assert imp1.processing_state == "QUEUED"
        assert imp1.result_status is None
        repo.add_dependency_edge(
            tenant_id=t1_id,
            project_import_id=imp1.id,
            source_component_id=c1_id,
            target_component_id=c2_id,
            source_version_id=v1_id,
            target_version_id=v2_id,
            relationship_type="depends_on",
            source_file="package.json",
        )
        repo.update_import_state(
            tenant_id=t1_id,
            import_id=imp1.id,
            processing_state="COMPLETED",
            result_status="COMPLETE",
        )
        imp2 = repo.create_import(
            tenant_id=t1_id, project_id=proj.id, archive_sha256="2" * 64, created_by=u1_id
        )
        proj_id, imp1_id, imp2_id = proj.id, imp1.id, imp2.id

    with SessionLocal() as s:
        repo = ProjectRepository(s)
        assert repo.get_project(tenant_id=t2_id, project_id=proj_id) is None
        assert repo.get_import(tenant_id=t2_id, import_id=imp1_id) is None
        assert len(repo.list_dependency_edges(tenant_id=t1_id, project_import_id=imp1_id)) == 1
        assert repo.list_dependency_edges(tenant_id=t1_id, project_import_id=imp2_id) == []

    # Cross-tenant FK rejection
    with pytest.raises(IntegrityError):
        with SessionLocal.begin() as s:
            ProjectRepository(s).create_import(
                tenant_id=t2_id, project_id=proj_id, archive_sha256="3" * 64, created_by=u1_id
            )
