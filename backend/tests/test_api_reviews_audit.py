"""API tests for Phase 9.3 Reviews and Audit endpoints."""

import uuid
from contextlib import nullcontext
from datetime import UTC, datetime
from typing import Any

from fastapi.testclient import TestClient

from trustgate.api.main import app
from trustgate.api.routes.auth import get_db_session
from trustgate.core.canonical import canonicalise_bytes
from trustgate.core.config import Settings, get_settings
from trustgate.core.fingerprint import hash_canonical_bytes
from trustgate.persistence.models_db import (
    AssessmentModel,
    AuditEventModel,
    ComponentVersionModel,
    DecisionModel,
    IdempotencyKeyModel,
    TenantModel,
    UserModel,
)
from trustgate.security.auth import Role, create_access_token
from trustgate.security.redaction import redact_secrets
from trustgate.services.review_service import ReviewDecisionRequest

TEST_SECRET = "phase93-test-jwt-secret-at-least-32-bytes"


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


def test_reviews_auth_rbac_and_listing() -> None:
    tid = uuid.uuid4()
    uid = uuid.uuid4()
    dev_tok = create_access_token(
        user_id=uid, tenant_id=tid, role=Role.DEVELOPER, secret_key=TEST_SECRET
    )
    rev_tok = create_access_token(
        user_id=uid, tenant_id=tid, role=Role.REVIEWER, secret_key=TEST_SECRET
    )
    assess = AssessmentModel(
        id=uuid.uuid4(),
        tenant_id=tid,
        component_id=uuid.uuid4(),
        component_version_id=uuid.uuid4(),
        status="COMPLETED",
        stage="FINALIZED",
    )
    app.dependency_overrides[get_settings] = lambda: Settings(jwt_secret_key=TEST_SECRET)
    app.dependency_overrides[get_db_session] = lambda: _FakeSession([[assess]])
    try:
        client = TestClient(app)
        assert client.get("/api/reviews").status_code == 401
        assert (
            client.get("/api/reviews", headers={"Authorization": f"Bearer {dev_tok}"}).status_code
            == 403
        )
        r_ok = client.get("/api/reviews", headers={"Authorization": f"Bearer {rev_tok}"})
        assert r_ok.status_code == 200
        assert len(r_ok.json()) == 1
        assert r_ok.json()[0]["id"] == str(assess.id)
    finally:
        app.dependency_overrides.clear()


def test_review_decision_validation_rbac_and_errors() -> None:
    tid = uuid.uuid4()
    uid = uuid.uuid4()
    rev_id = uuid.uuid4()
    dev_tok = create_access_token(
        user_id=uid, tenant_id=tid, role=Role.DEVELOPER, secret_key=TEST_SECRET
    )
    rev_tok = create_access_token(
        user_id=uid, tenant_id=tid, role=Role.REVIEWER, secret_key=TEST_SECRET
    )
    app.dependency_overrides[get_settings] = lambda: Settings(jwt_secret_key=TEST_SECRET)
    app.dependency_overrides[get_db_session] = lambda: _FakeSession([[]])
    try:
        client = TestClient(app)
        assert (
            client.post(
                f"/api/reviews/{rev_id}/decision",
                json={"decision": "APPROVE", "reason": "ok"},
            ).status_code
            == 401
        )
        assert (
            client.post(
                f"/api/reviews/{rev_id}/decision",
                json={"decision": "APPROVE", "reason": "ok"},
                headers={"Authorization": f"Bearer {dev_tok}"},
            ).status_code
            == 403
        )
        assert (
            client.post(
                f"/api/reviews/{rev_id}/decision",
                json={"decision": "INVALID", "reason": "ok"},
                headers={"Authorization": f"Bearer {rev_tok}"},
            ).status_code
            == 422
        )
        assert (
            client.post(
                f"/api/reviews/{rev_id}/decision",
                json={"decision": "APPROVE", "reason": "   "},
                headers={"Authorization": f"Bearer {rev_tok}"},
            ).status_code
            == 422
        )
        assert (
            client.post(
                f"/api/reviews/{rev_id}/decision",
                json={"decision": "APPROVE", "reason": "Looks good"},
                headers={"Authorization": f"Bearer {rev_tok}"},
            ).status_code
            == 404
        )
    finally:
        app.dependency_overrides.clear()


def test_review_decision_success_idempotency_and_conflict() -> None:
    tid = uuid.uuid4()
    uid = uuid.uuid4()
    comp_id = uuid.uuid4()
    ver_id = uuid.uuid4()
    rev_id = uuid.uuid4()
    rev_tok = create_access_token(
        user_id=uid, tenant_id=tid, role=Role.REVIEWER, secret_key=TEST_SECRET
    )
    assess = AssessmentModel(
        id=rev_id,
        tenant_id=tid,
        component_id=comp_id,
        component_version_id=ver_id,
        status="COMPLETED",
        stage="FINALIZED",
    )
    ver = ComponentVersionModel(
        id=ver_id,
        tenant_id=tid,
        component_id=comp_id,
        fingerprint="a" * 64,
        canonical_version="1.0.0",
        snapshot={},
    )
    user = UserModel(id=uid, tenant_id=tid, email="r@t.io", role="reviewer")
    tenant = TenantModel(id=tid, slug="t", name="T")
    dec = DecisionModel(
        id=uuid.uuid4(),
        tenant_id=tid,
        component_id=comp_id,
        assessment_id=rev_id,
        verdict="ALLOW",
        rule_id="HUMAN_REVIEW_APPROVE",
        reason="Approved",
        evidence_refs=[],
    )
    # Sequence for APPROVE:
    # 1. get_assessment -> [assess]
    # 2. list_for_assessment (existing decisions) -> []
    # 3. create_decision (lookup assessment) -> [assess]
    # 4. get_version -> [ver]
    # 5. approve_and_activate_baseline: lookup ver -> [ver], dec -> [dec], user -> [user],
    #    active baselines -> []
    # 6. append_event: tenant -> [tenant], last_event -> []
    fake_sess = _FakeSession(
        [[assess], [], [assess], [ver], [ver], [dec], [user], [], [tenant], []]
    )
    app.dependency_overrides[get_settings] = lambda: Settings(jwt_secret_key=TEST_SECRET)
    app.dependency_overrides[get_db_session] = lambda: fake_sess
    try:
        client = TestClient(app)
        r_ok = client.post(
            f"/api/reviews/{rev_id}/decision",
            json={"decision": "APPROVE", "reason": "Verified safe"},
            headers={"Authorization": f"Bearer {rev_tok}"},
        )
        assert r_ok.status_code == 200
        body = r_ok.json()
        assert body["decision"] == "APPROVE"
        assert body["baseline_id"] is not None

        # Idempotent replay
        req_hash = hash_canonical_bytes(
            canonicalise_bytes(
                redact_secrets(
                    ReviewDecisionRequest(
                        decision="APPROVE", reason="Verified safe"
                    ).model_dump(mode="json")
                )
            )
        ).digest
        cached = IdempotencyKeyModel(
            id=uuid.uuid4(),
            tenant_id=tid,
            key="rev-1",
            endpoint=f"/api/reviews/{rev_id}/decision",
            request_hash=req_hash,
            response_status=200,
            response_body=body,
        )
        app.dependency_overrides[get_db_session] = lambda: _FakeSession([[cached]])
        r_rep = client.post(
            f"/api/reviews/{rev_id}/decision",
            json={"decision": "APPROVE", "reason": "Verified safe"},
            headers={"Authorization": f"Bearer {rev_tok}", "Idempotency-Key": "rev-1"},
        )
        assert r_rep.status_code == 200
        assert r_rep.json() == body

        # Conflicting repeated decision -> 409
        app.dependency_overrides[get_db_session] = lambda: _FakeSession([[assess], [dec]])
        r_conf = client.post(
            f"/api/reviews/{rev_id}/decision",
            json={"decision": "REJECT", "reason": "Changed mind"},
            headers={"Authorization": f"Bearer {rev_tok}"},
        )
        assert r_conf.status_code == 409
    finally:
        app.dependency_overrides.clear()


def test_audit_endpoint_pagination_and_isolation() -> None:
    tid = uuid.uuid4()
    uid = uuid.uuid4()
    tok = create_access_token(
        user_id=uid, tenant_id=tid, role=Role.DEVELOPER, secret_key=TEST_SECRET
    )
    ev = AuditEventModel(
        id=uuid.uuid4(),
        tenant_id=tid,
        seq=1,
        event_type="review.approve",
        actor_id=uid,
        payload={"review_id": str(uuid.uuid4())},
        prev_hash="0" * 64,
        event_hash="b" * 64,
        created_at=datetime.now(UTC),
    )
    app.dependency_overrides[get_settings] = lambda: Settings(jwt_secret_key=TEST_SECRET)
    app.dependency_overrides[get_db_session] = lambda: _FakeSession([[ev]])
    try:
        client = TestClient(app)
        assert client.get("/api/audit").status_code == 401
        r_ok = client.get(
            "/api/audit?after_seq=0&limit=50",
            headers={"Authorization": f"Bearer {tok}"},
        )
        assert r_ok.status_code == 200
        data = r_ok.json()
        assert len(data) == 1
        assert data[0]["seq"] == 1
        assert data[0]["event_hash"] == "b" * 64
        assert data[0]["prev_hash"] == "0" * 64
    finally:
        app.dependency_overrides.clear()
