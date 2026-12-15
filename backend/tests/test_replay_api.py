"""API tests for Phase 12.7 GET /api/assessments/{assessment_id}/replay."""

import uuid
from datetime import UTC, datetime
from typing import Any

from fastapi.testclient import TestClient

from trustgate.api.main import app
from trustgate.api.routes.auth import get_db_session
from trustgate.core.config import Settings, get_settings
from trustgate.persistence.models_db import (
    AssessmentModel,
    BaselineModel,
    ComponentVersionModel,
    DecisionModel,
    PolicyVersionModel,
)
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
        self.added.append(obj)

    def execute(self, stmt: Any) -> _FakeResult:
        return _FakeResult(self._results.pop(0) if self._results else [])


def test_replay_versioned_and_legacy_and_404() -> None:
    tid = uuid.uuid4()
    uid = uuid.uuid4()
    tok = create_access_token(
        user_id=uid, tenant_id=tid, role=Role.DEVELOPER, secret_key=TEST_SECRET
    )
    comp_id = uuid.uuid4()
    ver_id = uuid.uuid4()
    assess_id = uuid.uuid4()
    pol_id = uuid.uuid4()
    hum_dec_id = uuid.uuid4()

    assess = AssessmentModel(
        id=assess_id,
        tenant_id=tid,
        component_id=comp_id,
        component_version_id=ver_id,
        policy_version_id=pol_id,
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
    pol = PolicyVersionModel(
        id=pol_id,
        policy_key="trustgate-core",
        version_tag="v3.0.0",
        policy_scope="system",
        tenant_id=None,
        ruleset_hash="b" * 64,
        ruleset_snapshot={"rules": []},
        canonical_version="1.0.0",
        evaluator_version="1.0.0",
        evaluator_build_hash="c" * 64,
    )
    sys_dec = DecisionModel(
        id=uuid.uuid4(),
        tenant_id=tid,
        component_id=comp_id,
        assessment_id=assess_id,
        verdict="REVIEW",
        rule_id="MCP-PERM-SENSITIVE",
        reason="Sensitive permission",
        evidence_refs=[],
        created_at=datetime.now(UTC),
    )
    hum_dec = DecisionModel(
        id=hum_dec_id,
        tenant_id=tid,
        component_id=comp_id,
        assessment_id=assess_id,
        verdict="ALLOW",
        rule_id="HUMAN_REVIEW_APPROVE",
        reason="Approved",
        evidence_refs=[],
        created_at=datetime.now(UTC),
    )
    bl = BaselineModel(
        id=uuid.uuid4(),
        tenant_id=tid,
        component_id=comp_id,
        component_version_id=ver_id,
        decision_id=hum_dec_id,
        approved_by=uid,
        fingerprint="a" * 64,
        is_active=True,
    )

    app.dependency_overrides[get_settings] = lambda: Settings(jwt_secret_key=TEST_SECRET)
    try:
        client = TestClient(app)
        sess = _FakeSession(
            [[assess], [ver], [pol], [sys_dec, hum_dec], [], [bl], [bl]]
        )
        app.dependency_overrides[get_db_session] = lambda: sess
        r_ok = client.get(
            f"/api/assessments/{assess_id}/replay",
            headers={"Authorization": f"Bearer {tok}"},
        )
        assert r_ok.status_code == 200
        body = r_ok.json()
        assert body["mode"] == "replay"
        assert body["replay_type"] == "CONTEXT_RECONSTRUCTION"
        assert body["is_current_verdict"] is False
        assert body["policy_replay_status"] == "VERSIONED"
        hr = body["historical_result"]
        assert hr["verdict"] == "review"
        assert hr["review_decision"] == "approve"
        assert hr["policy_version"]["ruleset_snapshot"] == {"rules": []}
        assert hr["policy_version"]["canonical_version"] == "1.0.0"
        assert hr["policy_version"]["evaluator_build_hash"] == "c" * 64
        assert hr["evidence"] is None
        assert hr["baseline_outcome_at_decision"] == "ACTIVATED"
        assert body["current_component_status"]["current_baseline_relation"] == "ACTIVE"
        assert sess.added == []

        # Legacy unversioned
        legacy_assess = AssessmentModel(
            id=assess_id,
            tenant_id=tid,
            component_id=comp_id,
            component_version_id=ver_id,
            policy_version_id=None,
            status="COMPLETED",
            stage="FINALIZED",
        )
        app.dependency_overrides[get_db_session] = lambda: _FakeSession(
            [[legacy_assess], [ver], [sys_dec], [], []]
        )
        r_leg = client.get(
            f"/api/assessments/{assess_id}/replay",
            headers={"Authorization": f"Bearer {tok}"},
        )
        assert r_leg.status_code == 200
        assert r_leg.json()["policy_replay_status"] == "LEGACY_UNVERSIONED"
        assert r_leg.json()["historical_result"]["policy_version"] is None

        # Cross-tenant / missing -> 404
        app.dependency_overrides[get_db_session] = lambda: _FakeSession([[]])
        assert (
            client.get(
                f"/api/assessments/{uuid.uuid4()}/replay",
                headers={"Authorization": f"Bearer {tok}"},
            ).status_code
            == 404
        )
    finally:
        app.dependency_overrides.clear()


def test_replay_equal_timestamps_deterministic_and_cross_tenant_policy_hidden() -> None:
    tid = uuid.uuid4()
    other_tid = uuid.uuid4()
    uid = uuid.uuid4()
    tok = create_access_token(
        user_id=uid, tenant_id=tid, role=Role.DEVELOPER, secret_key=TEST_SECRET
    )
    comp_id = uuid.uuid4()
    ver_id = uuid.uuid4()
    assess_id = uuid.uuid4()
    pol_id = uuid.uuid4()
    ts = datetime(2026, 12, 14, 12, 0, 0, tzinfo=UTC)

    assess = AssessmentModel(
        id=assess_id,
        tenant_id=tid,
        component_id=comp_id,
        component_version_id=ver_id,
        policy_version_id=pol_id,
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
    other_pol = PolicyVersionModel(
        id=pol_id,
        policy_key="secret-policy",
        version_tag="v1",
        policy_scope="tenant",
        tenant_id=other_tid,
        ruleset_hash="b" * 64,
        ruleset_snapshot={"rules": ["secret"]},
        canonical_version="1.0.0",
        evaluator_version="1.0.0",
        evaluator_build_hash="c" * 64,
    )
    d1 = DecisionModel(
        id=uuid.UUID("00000000-0000-0000-0000-000000000002"),
        tenant_id=tid,
        component_id=comp_id,
        assessment_id=assess_id,
        verdict="REVIEW",
        rule_id="RULE_1",
        reason="Review",
        evidence_refs=[],
        created_at=ts,
    )
    d2 = DecisionModel(
        id=uuid.UUID("00000000-0000-0000-0000-000000000001"),
        tenant_id=tid,
        component_id=comp_id,
        assessment_id=assess_id,
        verdict="BLOCK",
        rule_id="HUMAN_REVIEW_REJECT",
        reason="Rejected",
        evidence_refs=[],
        created_at=ts,
    )

    app.dependency_overrides[get_settings] = lambda: Settings(jwt_secret_key=TEST_SECRET)
    app.dependency_overrides[get_db_session] = lambda: _FakeSession(
        [[assess], [ver], [other_pol], [d1, d2], [], [], []]
    )
    try:
        client = TestClient(app)
        r = client.get(
            f"/api/assessments/{assess_id}/replay",
            headers={"Authorization": f"Bearer {tok}"},
        )
        assert r.status_code == 200
        hr = r.json()["historical_result"]
        assert hr["policy_version"] is None
        assert hr["review_decision"] == "block"
        assert [d["id"] for d in hr["decisions"]] == [str(d2.id), str(d1.id)]
    finally:
        app.dependency_overrides.clear()


def test_replay_multiple_system_decisions_precedence() -> None:
    tid = uuid.uuid4()
    uid = uuid.uuid4()
    tok = create_access_token(
        user_id=uid, tenant_id=tid, role=Role.DEVELOPER, secret_key=TEST_SECRET
    )
    comp_id = uuid.uuid4()
    ver_id = uuid.uuid4()
    assess_id = uuid.uuid4()
    ts = datetime(2026, 12, 14, 12, 0, 0, tzinfo=UTC)

    assess = AssessmentModel(
        id=assess_id,
        tenant_id=tid,
        component_id=comp_id,
        component_version_id=ver_id,
        policy_version_id=None,
        status="COMPLETED",
        stage="FINALIZED",
    )
    d_allow = DecisionModel(
        id=uuid.uuid4(),
        tenant_id=tid,
        component_id=comp_id,
        assessment_id=assess_id,
        verdict="ALLOW",
        rule_id="RULE_OK",
        reason="Passed",
        evidence_refs=[],
        created_at=ts,
    )
    d_block = DecisionModel(
        id=uuid.uuid4(),
        tenant_id=tid,
        component_id=comp_id,
        assessment_id=assess_id,
        verdict="BLOCK",
        rule_id="RULE_CRIT",
        reason="Critical issue",
        evidence_refs=[],
        created_at=ts,
    )

    app.dependency_overrides[get_settings] = lambda: Settings(jwt_secret_key=TEST_SECRET)
    app.dependency_overrides[get_db_session] = lambda: _FakeSession(
        [[assess], [], [d_allow, d_block], [], []]
    )
    try:
        client = TestClient(app)
        r = client.get(
            f"/api/assessments/{assess_id}/replay",
            headers={"Authorization": f"Bearer {tok}"},
        )
        assert r.status_code == 200
        hr = r.json()["historical_result"]
        assert hr["verdict"] == "block"
        assert hr["fingerprint"] is None
    finally:
        app.dependency_overrides.clear()
