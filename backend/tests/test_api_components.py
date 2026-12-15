"""Tests for Phase 9.2 Component, Passport, Change, Reassess & Assessment APIs."""

import uuid
from contextlib import nullcontext
from typing import Any

from fastapi.testclient import TestClient

from trustgate.api.main import app
from trustgate.api.routes.auth import get_db_session
from trustgate.core.canonical import canonicalise_bytes
from trustgate.core.config import Settings, get_settings
from trustgate.core.fingerprint import hash_canonical_bytes
from trustgate.core.identity import ComponentType
from trustgate.persistence.models_db import (
    AssessmentModel,
    BaselineModel,
    ComponentModel,
    ComponentVersionModel,
    DecisionModel,
    EvidenceSnapshotModel,
    IdempotencyKeyModel,
    MaterialChangeModel,
    TenantModel,
)
from trustgate.security.auth import Role, create_access_token
from trustgate.security.redaction import redact_secrets
from trustgate.services.component_service import RegisterComponentRequest

TEST_SECRET = "phase9-test-jwt-secret-at-least-32-bytes"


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


def test_detect_and_list_and_cross_tenant_404() -> None:
    tid = uuid.uuid4()
    uid = uuid.uuid4()
    tok = create_access_token(
        user_id=uid, tenant_id=tid, role=Role.DEVELOPER, secret_key=TEST_SECRET
    )
    app.dependency_overrides[get_settings] = lambda: Settings(jwt_secret_key=TEST_SECRET)
    try:
        client = TestClient(app)

        # 1. Static detect
        r_det = client.post(
            "/api/components/detect",
            json={"component_type": "PYPI_PACKAGE", "source": "FastAPI"},
            headers={"Authorization": f"Bearer {tok}"},
        )
        assert r_det.status_code == 200
        assert r_det.json()["normalized_source"] == "fastapi"

        # 2. List components
        comp = ComponentModel(
            id=uuid.uuid4(),
            tenant_id=tid,
            component_key="a" * 64,
            component_type="PYPI_PACKAGE",
            display_source="fastapi",
        )
        app.dependency_overrides[get_db_session] = lambda: _FakeSession([[comp]])
        r_list = client.get("/api/components", headers={"Authorization": f"Bearer {tok}"})
        assert r_list.status_code == 200
        assert len(r_list.json()) == 1

        # 3. Cross-tenant / missing passport -> 404
        app.dependency_overrides[get_db_session] = lambda: _FakeSession([[]])
        r_404 = client.get(
            f"/api/components/{uuid.uuid4()}/passport",
            headers={"Authorization": f"Bearer {tok}"},
        )
        assert r_404.status_code == 404
    finally:
        app.dependency_overrides.clear()


def test_register_component_returns_202_and_idempotency_replay() -> None:
    tid = uuid.uuid4()
    uid = uuid.uuid4()
    tok = create_access_token(
        user_id=uid, tenant_id=tid, role=Role.DEVELOPER, secret_key=TEST_SECRET
    )
    comp = ComponentModel(
        id=uuid.uuid4(),
        tenant_id=tid,
        component_key="b" * 64,
        component_type="PYPI_PACKAGE",
        display_source="fastapi",
    )
    ver = ComponentVersionModel(
        id=uuid.uuid4(),
        tenant_id=tid,
        component_id=comp.id,
        fingerprint="c" * 64,
        canonical_version="1.0.0",
        snapshot={"component_type": "PYPI_PACKAGE", "source": "fastapi"},
        submitted_version="0.115.0",
    )
    tenant = TenantModel(id=tid, slug="t", name="T")
    # Sequence of execute() calls in register_component (without idempotency key):
    # 1. get_or_create_component -> [comp]
    # 2. create_version (lookup comp) -> [comp]
    # 3. create_assessment (lookup ver) -> [ver]
    # 4. enqueue_job (dedup lookup) -> []
    # 5. append_event (tenant lookup) -> [tenant]
    # 6. append_event (last audit event) -> []
    fake_sess = _FakeSession([[comp], [comp], [], [ver], [], [tenant], []])
    app.dependency_overrides[get_settings] = lambda: Settings(jwt_secret_key=TEST_SECRET)
    app.dependency_overrides[get_db_session] = lambda: fake_sess
    try:
        client = TestClient(app)
        r_reg = client.post(
            "/api/components",
            json={
                "component_type": "PYPI_PACKAGE",
                "source": "FastAPI",
                "submitted_version": "0.115.0",
            },
            headers={"Authorization": f"Bearer {tok}"},
        )
        assert r_reg.status_code == 202
        body = r_reg.json()
        assert body["component_id"] == str(comp.id)
        assert body["status"] == "QUEUED"
        assert len(body["fingerprint"]) == 64

        # Idempotency replay returns cached response without creating new records
        req_hash = hash_canonical_bytes(
            canonicalise_bytes(
                redact_secrets(
                    RegisterComponentRequest(
                        component_type=ComponentType.PYPI_PACKAGE,
                        source="FastAPI",
                        submitted_version="0.115.0",
                    ).model_dump(mode="json")
                )
            )
        ).digest
        cached = IdempotencyKeyModel(
            id=uuid.uuid4(),
            tenant_id=tid,
            key="idem-1",
            endpoint="/api/components",
            request_hash=req_hash,
            response_status=202,
            response_body=body,
        )
        replay_sess = _FakeSession([[cached]])
        app.dependency_overrides[get_db_session] = lambda: replay_sess
        r_replay = client.post(
            "/api/components",
            json={
                "component_type": "PYPI_PACKAGE",
                "source": "FastAPI",
                "submitted_version": "0.115.0",
            },
            headers={"Authorization": f"Bearer {tok}", "Idempotency-Key": "idem-1"},
        )
        assert r_replay.status_code == 202
        assert r_replay.json() == body
        assert replay_sess.added == []
    finally:
        app.dependency_overrides.clear()


def test_passport_changes_reassess_and_assessment_detail() -> None:
    tid = uuid.uuid4()
    uid = uuid.uuid4()
    tok = create_access_token(
        user_id=uid, tenant_id=tid, role=Role.DEVELOPER, secret_key=TEST_SECRET
    )
    comp_id = uuid.uuid4()
    ver_id = uuid.uuid4()
    assess_id = uuid.uuid4()
    comp = ComponentModel(
        id=comp_id,
        tenant_id=tid,
        component_key="a" * 64,
        component_type="PYPI_PACKAGE",
        display_source="fastapi",
        current_version_id=ver_id,
    )
    baseline = BaselineModel(
        id=uuid.uuid4(),
        tenant_id=tid,
        component_id=comp_id,
        component_version_id=ver_id,
        fingerprint="e" * 64,
        is_active=True,
    )
    assess = AssessmentModel(
        id=assess_id,
        tenant_id=tid,
        component_id=comp_id,
        component_version_id=ver_id,
        status="COMPLETED",
        stage="FINALIZED",
    )
    decision = DecisionModel(
        id=uuid.uuid4(),
        tenant_id=tid,
        assessment_id=assess_id,
        verdict="ALLOW",
        rule_id="RULE_OK",
        reason="All checks passed",
    )
    change = MaterialChangeModel(
        id=uuid.uuid4(),
        tenant_id=tid,
        component_id=comp_id,
        assessment_id=assess_id,
        materiality="LOW",
        reassessment_scope="PARTIAL",
        changes=[{"field": "version", "old": "0.114.0", "new": "0.115.0"}],
    )
    evidence = EvidenceSnapshotModel(
        id=uuid.uuid4(),
        tenant_id=tid,
        assessment_id=assess_id,
        kind="PYPI_METADATA",
        status="VERIFIED",
        provenance="live",
        reason="ok",
    )

    app.dependency_overrides[get_settings] = lambda: Settings(jwt_secret_key=TEST_SECRET)
    try:
        client = TestClient(app)

        # 1. GET /api/components/{id}/passport
        app.dependency_overrides[get_db_session] = lambda: _FakeSession(
            [[comp], [baseline], [assess], [decision]]
        )
        r_pass = client.get(
            f"/api/components/{comp_id}/passport",
            headers={"Authorization": f"Bearer {tok}"},
        )
        assert r_pass.status_code == 200
        pj = r_pass.json()
        assert pj["component"]["id"] == str(comp_id)
        assert pj["active_baseline"]["fingerprint"] == "e" * 64
        assert pj["latest_assessment"]["verdict"] == "ALLOW"

        # 2. GET /api/components/{id}/changes
        app.dependency_overrides[get_db_session] = lambda: _FakeSession([[comp], [change]])
        r_chg = client.get(
            f"/api/components/{comp_id}/changes",
            headers={"Authorization": f"Bearer {tok}"},
        )
        assert r_chg.status_code == 200
        assert len(r_chg.json()) == 1
        assert r_chg.json()[0]["materiality"] == "LOW"

        # 3. POST /api/components/{id}/reassess -> 202
        ver = ComponentVersionModel(
            id=ver_id,
            tenant_id=tid,
            component_id=comp_id,
            fingerprint="e" * 64,
            canonical_version="1.0.0",
            snapshot={},
        )
        app.dependency_overrides[get_db_session] = lambda: _FakeSession([[comp], [ver], []])
        r_reassess = client.post(
            f"/api/components/{comp_id}/reassess",
            headers={"Authorization": f"Bearer {tok}"},
        )
        assert r_reassess.status_code == 202
        assert r_reassess.json()["status"] == "QUEUED"

        # 4. GET /api/assessments/{id}
        app.dependency_overrides[get_db_session] = lambda: _FakeSession(
            [[assess], [evidence], [decision]]
        )
        r_assess = client.get(
            f"/api/assessments/{assess_id}",
            headers={"Authorization": f"Bearer {tok}"},
        )
        assert r_assess.status_code == 200
        aj = r_assess.json()
        assert aj["id"] == str(assess_id)
        assert len(aj["evidence"]) == 1
        assert len(aj["decisions"]) == 1
        assert aj["decisions"][0]["verdict"] == "ALLOW"
    finally:
        app.dependency_overrides.clear()


def test_component_endpoints_security_and_validation() -> None:
    tid = uuid.uuid4()
    uid = uuid.uuid4()
    tok = create_access_token(
        user_id=uid, tenant_id=tid, role=Role.DEVELOPER, secret_key=TEST_SECRET
    )
    app.dependency_overrides[get_settings] = lambda: Settings(jwt_secret_key=TEST_SECRET)
    app.dependency_overrides[get_db_session] = lambda: _FakeSession([])
    try:
        client = TestClient(app)

        # Unauthenticated requests -> 401
        r_unauth = client.get("/api/components")
        assert r_unauth.status_code == 401

        # Client cannot supply server-controlled fields (extra="forbid" -> 422)
        r_extra = client.post(
            "/api/components",
            json={
                "component_type": "PYPI_PACKAGE",
                "source": "fastapi",
                "fingerprint": "0" * 64,
                "verdict": "ALLOW",
            },
            headers={"Authorization": f"Bearer {tok}"},
        )
        assert r_extra.status_code == 422

        # Cross-tenant / missing 404s on changes, reassess, assessment detail
        missing_id = uuid.uuid4()
        assert (
            client.get(
                f"/api/components/{missing_id}/changes",
                headers={"Authorization": f"Bearer {tok}"},
            ).status_code
            == 404
        )
        assert (
            client.post(
                f"/api/components/{missing_id}/reassess",
                headers={"Authorization": f"Bearer {tok}"},
            ).status_code
            == 404
        )
        assert (
            client.get(
                f"/api/assessments/{missing_id}",
                headers={"Authorization": f"Bearer {tok}"},
            ).status_code
            == 404
        )
    finally:
        app.dependency_overrides.clear()
