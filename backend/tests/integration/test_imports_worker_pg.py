"""PostgreSQL 16 integration tests for Task 11.4 project ZIP import worker & API."""

import io
import json
import uuid
import zipfile
from pathlib import Path

import pytest
from sqlalchemy.orm import sessionmaker

from trustgate.core.config import get_settings
from trustgate.jobs.worker import AssessmentWorker
from trustgate.persistence.repositories import TenantRepository, UserRepository
from trustgate.services.import_service import (
    create_project_import,
    get_project_import_status,
)

pytest_plugins = ("tests.integration.test_postgres_persistence",)
pytestmark = pytest.mark.integration


def _zip_bytes(items: list[tuple[str, bytes]]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w") as zf:
        for name, content in items:
            zf.writestr(name, content)
    return buf.getvalue()


def test_pg_project_import_worker_complete_and_empty_partial(
    pg_engine,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,  # noqa: F811
) -> None:
    monkeypatch.setenv("IMPORT_STAGING_DIR", str(tmp_path))
    get_settings.cache_clear()
    SessionLocal = sessionmaker(bind=pg_engine, expire_on_commit=False)
    with SessionLocal.begin() as s:
        t = TenantRepository(s).create_tenant(
            slug=f"imp-{uuid.uuid4().hex[:8]}", name="Import Tenant"
        )
        u = UserRepository(s).create_user(
            tenant_id=t.id, email=f"u-{uuid.uuid4().hex[:8]}@t.io", role="developer"
        )
        tid, uid = t.id, u.id

    pkg_zip = _zip_bytes(
        [
            (
                "package.json",
                json.dumps(
                    {"name": "web-app", "version": "1.0.0", "dependencies": {"express": "^4.18.0"}}
                ).encode(),
            )
        ]
    )
    with SessionLocal.begin() as s:
        res1 = create_project_import(
            session=s,
            tenant_id=tid,
            actor_id=uid,
            project_name="Web App",
            file_obj=io.BytesIO(pkg_zip),
            staging_dir=str(tmp_path),
        )
        imp1_id = uuid.UUID(res1["import_id"])
        proj_id = uuid.UUID(res1["project_id"])

    worker = AssessmentWorker(session_factory=SessionLocal.begin)
    assert worker.run_once(tenant_ids=[tid]) == 1

    with SessionLocal() as s:
        st1 = get_project_import_status(session=s, tenant_id=tid, import_id=imp1_id)
        assert st1["processing_state"] == "COMPLETED"
        assert st1["result_status"] == "COMPLETE"
        assert len(st1["components"]) == 2
        assert len(st1["dependency_edges"]) == 1

    # Re-import with empty/unsupported ZIP -> PARTIAL + NO_PARSEABLE_MANIFESTS
    empty_zip = _zip_bytes([("README.md", b"# Empty")])
    with SessionLocal.begin() as s:
        res2 = create_project_import(
            session=s,
            tenant_id=tid,
            actor_id=uid,
            project_name="Web App",
            project_id=proj_id,
            file_obj=io.BytesIO(empty_zip),
            staging_dir=str(tmp_path),
        )
        imp2_id = uuid.UUID(res2["import_id"])

    assert worker.run_once(tenant_ids=[tid]) == 1

    with SessionLocal() as s:
        st2 = get_project_import_status(session=s, tenant_id=tid, import_id=imp2_id)
        assert st2["processing_state"] == "COMPLETED"
        assert st2["result_status"] == "PARTIAL"
        assert st2["components"] == []
        assert st2["warnings"][0]["code"] == "NO_PARSEABLE_MANIFESTS"
        # Historical import 1 dependency graph preserved
        st1_again = get_project_import_status(session=s, tenant_id=tid, import_id=imp1_id)
        assert len(st1_again["dependency_edges"]) == 1


def test_pg_e2e_fastapi_upload_worker_and_status_api(
    pg_engine,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,  # noqa: F811
) -> None:
    from fastapi.testclient import TestClient

    from trustgate.api.main import app
    from trustgate.api.routes.auth import get_db_session
    from trustgate.core.config import Settings
    from trustgate.security.auth import Role, create_access_token

    monkeypatch.setenv("IMPORT_STAGING_DIR", str(tmp_path))
    get_settings.cache_clear()
    SessionLocal = sessionmaker(bind=pg_engine, expire_on_commit=False)

    with SessionLocal.begin() as s:
        t1 = TenantRepository(s).create_tenant(slug=f"e2e1-{uuid.uuid4().hex[:8]}", name="E2E 1")
        t2 = TenantRepository(s).create_tenant(slug=f"e2e2-{uuid.uuid4().hex[:8]}", name="E2E 2")
        u1 = UserRepository(s).create_user(
            tenant_id=t1.id, email=f"u1-{uuid.uuid4().hex[:8]}@t.io", role="developer"
        )
        u2 = UserRepository(s).create_user(
            tenant_id=t2.id, email=f"u2-{uuid.uuid4().hex[:8]}@t.io", role="developer"
        )
        t1_id, t2_id, u1_id, u2_id = t1.id, t2.id, u1.id, u2.id

    secret = "t" * 40
    tok1 = create_access_token(
        user_id=u1_id, tenant_id=t1_id, role=Role.DEVELOPER, secret_key=secret
    )
    tok2 = create_access_token(
        user_id=u2_id, tenant_id=t2_id, role=Role.DEVELOPER, secret_key=secret
    )

    def _db_dep():
        with SessionLocal.begin() as s:
            yield s

    app.dependency_overrides[get_settings] = lambda: Settings(
        jwt_secret_key=secret, import_staging_dir=str(tmp_path)
    )
    app.dependency_overrides[get_db_session] = _db_dep
    try:
        client = TestClient(app)
        multi_zip = _zip_bytes(
            [
                (
                    "package.json",
                    json.dumps(
                        {"name": "app", "version": "1.0.0", "dependencies": {"express": "^4.18.0"}}
                    ).encode(),
                ),
                ("requirements.txt", b"fastapi>=0.110\n"),
                (
                    "bom.json",
                    json.dumps(
                        {
                            "bomFormat": "CycloneDX",
                            "specVersion": "1.5",
                            "components": [{"name": "lodash", "version": "4.17.21"}],
                        }
                    ).encode(),
                ),
                (
                    "mcp.json",
                    json.dumps(
                        {"mcpServers": {"docs": {"command": "npx", "args": ["docs"]}}}
                    ).encode(),
                ),
            ]
        )
        r_up = client.post(
            "/api/projects/imports",
            data={"project_name": "Multi Eco"},
            files={"file": ("multi.zip", multi_zip, "application/zip")},
            headers={"Authorization": f"Bearer {tok1}"},
        )
        assert r_up.status_code == 202
        up_body = r_up.json()
        assert up_body["processing_state"] == "QUEUED"
        assert up_body["result_status"] is None

        worker = AssessmentWorker(session_factory=SessionLocal.begin)
        # 1 run_project_import job + 1 downstream run_assessment job for the eligible component
        assert worker.run_once(tenant_ids=[t1_id]) == 2

        with SessionLocal.begin() as s_verify:
            from sqlalchemy import select

            from trustgate.persistence.models_db import AssessmentModel, JobModel

            jobs = list(
                s_verify.execute(select(JobModel).where(JobModel.tenant_id == t1_id))
                .scalars()
                .all()
            )
            assert len(jobs) == 2
            assert {j.job_type for j in jobs} == {"run_project_import", "run_assessment"}
            assert all(j.status == "COMPLETED" for j in jobs)

            assessments = list(
                s_verify.execute(select(AssessmentModel).where(AssessmentModel.tenant_id == t1_id))
                .scalars()
                .all()
            )
            assert len(assessments) == 1
            assert assessments[0].status == "COMPLETED"

        r_st = client.get(
            up_body["status_url"],
            headers={"Authorization": f"Bearer {tok1}"},
        )
        assert r_st.status_code == 200
        st = r_st.json()
        assert st["processing_state"] == "COMPLETED"
        assert st["result_status"] == "COMPLETE"
        assert set(st["project"]["detected_ecosystems"]) == {"mcp", "npm", "python", "sbom"}
        assert len(st["components"]) >= 4
        assert len(st["dependency_edges"]) == 1

        # Cross-tenant isolation -> 404
        assert (
            client.get(
                up_body["status_url"],
                headers={"Authorization": f"Bearer {tok2}"},
            ).status_code
            == 404
        )
    finally:
        app.dependency_overrides.clear()


def test_pg_e2e_invalid_archive_rejected_cleanly(
    pg_engine,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from fastapi.testclient import TestClient

    from trustgate.api.main import app
    from trustgate.api.routes.auth import get_db_session
    from trustgate.core.config import Settings
    from trustgate.security.auth import Role, create_access_token

    monkeypatch.setenv("IMPORT_STAGING_DIR", str(tmp_path))
    get_settings.cache_clear()
    SessionLocal = sessionmaker(bind=pg_engine, expire_on_commit=False)

    with SessionLocal.begin() as session:
        t1 = TenantRepository(session).create_tenant(
            slug=f"imp-inv-{uuid.uuid4().hex[:8]}", name="Invalid Zip Tenant"
        )
        u1 = UserRepository(session).create_user(
            tenant_id=t1.id, email=f"u1-{uuid.uuid4().hex[:8]}@t.io", role="developer"
        )
        t1_id, u1_id = t1.id, u1.id

    secret = "t" * 40
    tok1 = create_access_token(
        user_id=u1_id, tenant_id=t1_id, role=Role.DEVELOPER, secret_key=secret
    )

    def _override_db():
        with SessionLocal.begin() as session:
            yield session

    app.dependency_overrides[get_db_session] = _override_db
    app.dependency_overrides[get_settings] = lambda: Settings(
        jwt_secret_key=secret, import_staging_dir=str(tmp_path)
    )
    try:
        client = TestClient(app)
        r_bad = client.post(
            "/api/projects/imports",
            data={"project_name": "Bad Zip"},
            files={"file": ("bad.zip", b"not a zip archive", "application/zip")},
            headers={"Authorization": f"Bearer {tok1}"},
        )
        assert r_bad.status_code == 202
        up_body = r_bad.json()
        assert up_body["processing_state"] == "QUEUED"
        assert up_body["result_status"] is None

        worker = AssessmentWorker(session_factory=SessionLocal.begin)
        # Invalid archive fails permanently on 1 run_project_import job; no assessment is enqueued
        assert worker.run_once(tenant_ids=[t1_id]) == 1

        with SessionLocal.begin() as s_verify:
            from sqlalchemy import select

            from trustgate.persistence.models_db import AssessmentModel, JobModel

            jobs = list(
                s_verify.execute(select(JobModel).where(JobModel.tenant_id == t1_id))
                .scalars()
                .all()
            )
            assert len(jobs) == 1
            assert {j.job_type for j in jobs} == {"run_project_import"}
            assert all(j.status == "COMPLETED" for j in jobs)

            assessments = list(
                s_verify.execute(select(AssessmentModel).where(AssessmentModel.tenant_id == t1_id))
                .scalars()
                .all()
            )
            assert len(assessments) == 0

        r_st = client.get(
            up_body["status_url"],
            headers={"Authorization": f"Bearer {tok1}"},
        )
        assert r_st.status_code == 200
        st = r_st.json()
        assert st["processing_state"] == "FAILED"
        assert st["result_status"] == "FAILED"
        assert st["components"] == []
        assert st["dependency_edges"] == []
    finally:
        app.dependency_overrides.clear()
        get_settings.cache_clear()
