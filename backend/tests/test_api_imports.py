"""API tests for Phase 11.4 Project ZIP Import endpoints."""

import io
import uuid
import zipfile
from contextlib import nullcontext
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from trustgate.api.main import app
from trustgate.api.routes.auth import get_db_session
from trustgate.core.config import Settings, get_settings
from trustgate.persistence.models_db import ProjectImportModel, ProjectModel
from trustgate.security.auth import Role, create_access_token

TEST_SECRET = "t" * 40


class _FakeScalars:
    def __init__(self, items: list[Any]) -> None:
        self._items = items

    def all(self) -> list[Any]:
        return self._items


class _FakeResult:
    def __init__(self, items: list[Any]) -> None:
        self._items = items

    def scalar_one_or_none(self) -> Any:
        return self._items[0] if self._items else None

    def scalars(self) -> _FakeScalars:
        return _FakeScalars(self._items)


class _FakeSession:
    def __init__(self, results: list[list[Any]]) -> None:
        self._results = list(results)
        self.added: list[Any] = []

    def add(self, obj: Any) -> None:
        if getattr(obj, "id", None) is None:
            obj.id = uuid.uuid4()
        self.added.append(obj)

    def flush(self) -> None:
        return None

    def begin_nested(self) -> Any:
        return nullcontext()

    def execute(self, stmt: Any) -> _FakeResult:
        return _FakeResult(self._results.pop(0) if self._results else [])


def _make_zip_bytes() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w") as zf:
        zf.writestr("package.json", '{"name": "demo", "version": "1.0.0"}')
    return buf.getvalue()


def test_upload_project_import_202_and_validation(tmp_path: Path) -> None:
    tid = uuid.uuid4()
    uid = uuid.uuid4()
    tok = create_access_token(
        user_id=uid, tenant_id=tid, role=Role.DEVELOPER, secret_key=TEST_SECRET
    )
    app.dependency_overrides[get_settings] = lambda: Settings(
        jwt_secret_key=TEST_SECRET, import_staging_dir=str(tmp_path)
    )
    app.dependency_overrides[get_db_session] = lambda: _FakeSession([[]])
    try:
        client = TestClient(app)
        assert client.post("/api/projects/imports").status_code == 401

        r_blank = client.post(
            "/api/projects/imports",
            data={"project_name": "   "},
            files={"file": ("proj.zip", _make_zip_bytes(), "application/zip")},
            headers={"Authorization": f"Bearer {tok}"},
        )
        assert r_blank.status_code == 422

        r_ok = client.post(
            "/api/projects/imports",
            data={"project_name": "Demo Project"},
            files={"file": ("proj.zip", _make_zip_bytes(), "application/zip")},
            headers={"Authorization": f"Bearer {tok}"},
        )
        assert r_ok.status_code == 202
        body = r_ok.json()
        assert body["processing_state"] == "QUEUED"
        assert body["result_status"] is None
        assert body["status_url"] == f"/api/projects/imports/{body['import_id']}"
    finally:
        app.dependency_overrides.clear()


def test_get_import_status_and_cross_tenant_404() -> None:
    tid = uuid.uuid4()
    uid = uuid.uuid4()
    tok = create_access_token(
        user_id=uid, tenant_id=tid, role=Role.DEVELOPER, secret_key=TEST_SECRET
    )
    proj_id = uuid.uuid4()
    imp_id = uuid.uuid4()
    proj = ProjectModel(id=proj_id, tenant_id=tid, name="Demo", slug="demo")
    imp = ProjectImportModel(
        id=imp_id,
        tenant_id=tid,
        project_id=proj_id,
        archive_sha256="a" * 64,
        processing_state="COMPLETED",
        result_status="PARTIAL",
        file_inventory=[
            {
                "detected_ecosystems": [],
                "detected_files": [],
                "unsupported_files": [{"path": "README.md", "status": "UNSUPPORTED"}],
                "components": [],
            }
        ],
        warnings=[
            {"code": "NO_PARSEABLE_MANIFESTS", "message": "No parseable supported manifests found."}
        ],
        created_by=uid,
    )
    app.dependency_overrides[get_settings] = lambda: Settings(jwt_secret_key=TEST_SECRET)
    try:
        client = TestClient(app)
        app.dependency_overrides[get_db_session] = lambda: _FakeSession([[imp], [proj], []])
        r_ok = client.get(
            f"/api/projects/imports/{imp_id}",
            headers={"Authorization": f"Bearer {tok}"},
        )
        assert r_ok.status_code == 200
        data = r_ok.json()
        assert data["processing_state"] == "COMPLETED"
        assert data["result_status"] == "PARTIAL"
        assert data["components"] == []
        assert data["warnings"][0]["code"] == "NO_PARSEABLE_MANIFESTS"
        assert len(data["unsupported_files"]) == 1

        app.dependency_overrides[get_db_session] = lambda: _FakeSession([[]])
        assert (
            client.get(
                f"/api/projects/imports/{uuid.uuid4()}",
                headers={"Authorization": f"Bearer {tok}"},
            ).status_code
            == 404
        )
    finally:
        app.dependency_overrides.clear()


def test_upload_oversized_content_length_and_streamed_body_413(
    tmp_path: Path, monkeypatch: Any
) -> None:
    import trustgate.api.routes.imports as imports_route

    monkeypatch.setattr(imports_route, "_MAX_REQUEST_BYTES", 100)
    tid = uuid.uuid4()
    uid = uuid.uuid4()
    tok = create_access_token(
        user_id=uid, tenant_id=tid, role=Role.DEVELOPER, secret_key=TEST_SECRET
    )
    app.dependency_overrides[get_settings] = lambda: Settings(
        jwt_secret_key=TEST_SECRET, import_staging_dir=str(tmp_path)
    )
    app.dependency_overrides[get_db_session] = lambda: _FakeSession([[]])
    try:
        client = TestClient(app)
        # 1. Oversized Content-Length / body
        r_big = client.post(
            "/api/projects/imports",
            data={"project_name": "Big"},
            files={"file": ("big.zip", b"A" * 200, "application/zip")},
            headers={"Authorization": f"Bearer {tok}"},
        )
        assert r_big.status_code == 413

        # 2. Spoofed small Content-Length with oversized actual streamed body
        r_spoof = client.post(
            "/api/projects/imports",
            data={"project_name": "Spoof"},
            files={"file": ("spoof.zip", b"B" * 200, "application/zip")},
            headers={"Authorization": f"Bearer {tok}", "Content-Length": "10"},
        )
        assert r_spoof.status_code == 413
    finally:
        app.dependency_overrides.clear()


def test_get_db_session_commits_before_response_and_rolls_back_on_error() -> None:
    from contextlib import contextmanager
    from types import SimpleNamespace

    import pytest

    from trustgate.api.routes.auth import get_db_session
    from trustgate.core.config import Settings

    events: list[str] = []

    class _FakeFactory:
        @contextmanager
        def begin(self):
            events.append("begin")
            try:
                yield SimpleNamespace()
                events.append("commit")
            except Exception:
                events.append("rollback")
                raise

    req = SimpleNamespace(
        app=SimpleNamespace(state=SimpleNamespace(db_session_factory=_FakeFactory()))
    )
    gen = get_db_session(req, Settings())  # type: ignore[arg-type]
    next(gen)
    assert events == ["begin"]
    with pytest.raises(StopIteration):
        next(gen)
    assert events == ["begin", "commit"]

    events.clear()
    gen_err = get_db_session(req, Settings())  # type: ignore[arg-type]
    next(gen_err)
    with pytest.raises(RuntimeError, match="boom"):
        gen_err.throw(RuntimeError("boom"))
    assert events == ["begin", "rollback"]


def test_classify_assessment_eligibility_rules() -> None:
    from trustgate.services.import_service import classify_assessment_eligibility

    assert (
        classify_assessment_eligibility(
            name="fastapi",
            component_type="PYPI_PACKAGE",
            declared_version=">=0.115.0",
            resolved_version="0.115.0",
        )
        == "ELIGIBLE"
    )
    assert (
        classify_assessment_eligibility(
            name="fastapi",
            component_type="PYPI_PACKAGE",
            declared_version=">=0.115.0",
            resolved_version=None,
        )
        == "NEEDS_RESOLUTION"
    )
    assert (
        classify_assessment_eligibility(
            name="",
            component_type="PYPI_PACKAGE",
            declared_version="1.0.0",
            resolved_version="1.0.0",
        )
        == "INELIGIBLE"
    )
    assert (
        classify_assessment_eligibility(
            name="custom-bin",
            component_type="OTHER",
            declared_version="1.0.0",
            resolved_version="1.0.0",
        )
        == "UNSUPPORTED"
    )
    assert (
        classify_assessment_eligibility(
            name="github-mcp",
            component_type="MCP_SERVER",
            declared_version=None,
            resolved_version=None,
            has_mcp_evidence=True,
        )
        == "ELIGIBLE"
    )
    assert (
        classify_assessment_eligibility(
            name="github-mcp",
            component_type="MCP_SERVER",
            declared_version=None,
            resolved_version=None,
            has_mcp_evidence=False,
        )
        == "NEEDS_RESOLUTION"
    )
