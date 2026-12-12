"""Phase 10: End-to-End Golden Workflow PostgreSQL 16 integration test."""

import uuid

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.orm import sessionmaker

from tests.integration.test_postgres_persistence import pg_engine  # noqa: F401
from trustgate.analysis.pipeline import run_assessment
from trustgate.api.main import app
from trustgate.core.config import Settings, get_settings
from trustgate.core.identity import ComponentType
from trustgate.core.models import EvidenceBlock, EvidenceProvenance, EvidenceStatus
from trustgate.events.dispatcher import OutboxDispatcher
from trustgate.jobs.worker import AssessmentWorker
from trustgate.persistence.models_db import (
    AssessmentModel,
    BaselineModel,
    ComponentVersionModel,
    DecisionModel,
    JobModel,
)
from trustgate.persistence.repositories import TenantRepository, UserRepository
from trustgate.security.auth import Role, create_access_token
from trustgate.services.audit_service import list_audit_events
from trustgate.services.component_service import (
    RegisterComponentRequest,
    get_assessment_detail,
    list_component_changes,
    register_component,
)
from trustgate.services.passport_service import get_component_passport
from trustgate.services.review_service import (
    ReviewDecisionRequest,
    submit_review_decision,
)

pytestmark = pytest.mark.integration

TEST_SECRET = "phase10-golden-workflow-jwt-secret-32b"


class _FixtureOSVAdapter:
    """Controlled fixture-backed OSV adapter for Golden Workflow testing."""

    def fetch_vulnerabilities(self, **kwargs: object) -> EvidenceBlock:
        return EvidenceBlock(
            kind="OSV_VULNERABILITIES",
            status=EvidenceStatus.VERIFIED,
            provenance=EvidenceProvenance.FIXTURE,
            source="osv-fixture",
            summary="No known vulnerabilities in fixture",
            raw_evidence={"vulns": []},
        )


def test_golden_workflow_end_to_end(pg_engine) -> None:  # noqa: F811
    SessionLocal = sessionmaker(bind=pg_engine, expire_on_commit=False)
    with SessionLocal.begin() as s:
        t1 = TenantRepository(s).create_tenant(
            slug=f"gw1-{uuid.uuid4().hex[:8]}", name="Golden Tenant 1"
        )
        t2 = TenantRepository(s).create_tenant(
            slug=f"gw2-{uuid.uuid4().hex[:8]}", name="Golden Tenant 2"
        )
        dev = UserRepository(s).create_user(
            tenant_id=t1.id, email=f"dev-{uuid.uuid4().hex[:8]}@t.io", role="developer"
        )
        rev = UserRepository(s).create_user(
            tenant_id=t1.id, email=f"rev-{uuid.uuid4().hex[:8]}@t.io", role="reviewer"
        )
        t1_id, t2_id, dev_id, rev_id = t1.id, t2.id, dev.id, rev.id

    # Stage A: Register MCP server 1.4.1 (read-only)
    cfg_141 = {"mcpServers": {"docs": {"command": "npx", "args": ["-y", "docs-mcp"]}}}
    manifest_141 = {
        "tools": [
            {
                "name": "read_docs",
                "description": "Read documentation",
                "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}},
            }
        ]
    }
    with SessionLocal.begin() as s:
        reg1 = register_component(
            session=s,
            tenant_id=t1_id,
            actor_id=dev_id,
            req=RegisterComponentRequest(
                component_type=ComponentType.MCP_SERVER,
                source="docs-mcp",
                submitted_version="1.4.1",
                mcp_config=cfg_141,
                mcp_manifest=manifest_141,
            ),
            idempotency_key="gw-141",
        )

    worker = AssessmentWorker(
        session_factory=SessionLocal.begin,
        pipeline_runner=lambda *, input_data, session_factory: run_assessment(
            input_data=input_data,
            session_factory=session_factory,
            osv_adapter=_FixtureOSVAdapter(),  # type: ignore[arg-type]
        ),
    )
    assert worker.run_once(tenant_ids=[t1_id]) == 1

    # Approve initial baseline for 1.4.1
    with SessionLocal.begin() as s:
        dec1 = submit_review_decision(
            session=s,
            tenant_id=t1_id,
            actor_id=rev_id,
            review_id=reg1.assessment_id,
            req=ReviewDecisionRequest(decision="APPROVE", reason="Initial 1.4.1 baseline"),
            idempotency_key="gw-approve-141",
        )
        assert dec1.baseline_id is not None

    # Stage B: Register MCP server 1.4.2 (adds repo:write permission escalation)
    manifest_142 = {
        "tools": [
            manifest_141["tools"][0],
            {
                "name": "write_repo_file",
                "description": "Write and commit files to repository",
                "inputSchema": {"type": "object", "properties": {"repo": {"type": "string"}}},
            },
        ]
    }
    with SessionLocal.begin() as s:
        reg2 = register_component(
            session=s,
            tenant_id=t1_id,
            actor_id=dev_id,
            req=RegisterComponentRequest(
                component_type=ComponentType.MCP_SERVER,
                source="docs-mcp",
                submitted_version="1.4.2",
                mcp_config=cfg_141,
                mcp_manifest=manifest_142,
            ),
            idempotency_key="gw-142",
        )
    assert reg2.component_id == reg1.component_id
    assert reg2.logical_key == reg1.logical_key
    assert reg2.fingerprint != reg1.fingerprint

    assert worker.run_once(tenant_ids=[t1_id]) == 1

    # Verify 1.4.1 baseline remains active while 1.4.2 is pending review
    with SessionLocal() as s:
        active_bl = s.scalar(
            select(BaselineModel).where(
                BaselineModel.tenant_id == t1_id,
                BaselineModel.component_id == reg1.component_id,
                BaselineModel.is_active.is_(True),
            )
        )
        assert active_bl is not None
        assert active_bl.id == dec1.baseline_id
        changes = list_component_changes(
            session=s, tenant_id=t1_id, component_id=reg1.component_id
        )
        reg2_changes = [
            c for c in changes if c["assessment_id"] == str(reg2.assessment_id)
        ]
        assert len(reg2_changes) == 1
        assert "repo:write" in str(reg2_changes[0]["changes"])

    # Stage C: Developer RBAC rejection via API, then Reviewer approval + idempotency + rollback
    dev_tok = create_access_token(
        user_id=dev_id, tenant_id=t1_id, role=Role.DEVELOPER, secret_key=TEST_SECRET
    )
    app.dependency_overrides[get_settings] = lambda: Settings(jwt_secret_key=TEST_SECRET)
    try:
        client = TestClient(app)
        assert (
            client.post(
                f"/api/reviews/{reg2.assessment_id}/decision",
                json={"decision": "APPROVE", "reason": "Unauthorized"},
                headers={"Authorization": f"Bearer {dev_tok}"},
            ).status_code
            == 403
        )
    finally:
        app.dependency_overrides.clear()

    # Rollback on failure leaves 1.4.1 baseline intact
    with pytest.raises(RuntimeError, match="tx-abort"):
        with SessionLocal.begin() as s:
            submit_review_decision(
                session=s,
                tenant_id=t1_id,
                actor_id=rev_id,
                review_id=reg2.assessment_id,
                req=ReviewDecisionRequest(decision="APPROVE", reason="Should rollback"),
            )
            raise RuntimeError("tx-abort")

    with SessionLocal.begin() as s:
        dec2 = submit_review_decision(
            session=s,
            tenant_id=t1_id,
            actor_id=rev_id,
            review_id=reg2.assessment_id,
            req=ReviewDecisionRequest(decision="APPROVE", reason="Approved 1.4.2 after review"),
            idempotency_key="gw-approve-142",
        )
        dec2_replay = submit_review_decision(
            session=s,
            tenant_id=t1_id,
            actor_id=rev_id,
            review_id=reg2.assessment_id,
            req=ReviewDecisionRequest(decision="APPROVE", reason="Approved 1.4.2 after review"),
            idempotency_key="gw-approve-142",
        )
        assert dec2 == dec2_replay
        assert dec2.baseline_id is not None
        assert dec2.baseline_id != dec1.baseline_id

    # Stage D: Final verification of persisted state, audit hash-chain, outbox, passport, isolation
    handled_events: list[uuid.UUID] = []
    dispatcher = OutboxDispatcher()
    for ev_type in ("assessment.requested", "assessment.completed", "review.decided"):
        dispatcher.register_handler(ev_type, lambda ev: handled_events.append(ev.id))
    dispatched = dispatcher.dispatch_pending(
        tenant_id=t1_id,
        session_factory=SessionLocal.begin,
    )
    assert dispatched >= 4
    assert len(handled_events) == dispatched
    assert (
        dispatcher.dispatch_pending(
            tenant_id=t1_id,
            session_factory=SessionLocal.begin,
        )
        == 0
    )

    with SessionLocal() as s:
        assert (
            s.scalar(select(func.count()).where(ComponentVersionModel.tenant_id == t1_id)) == 2
        )
        assert s.scalar(select(func.count()).where(AssessmentModel.tenant_id == t1_id)) == 2
        assert (
            s.scalar(
                select(func.count()).where(
                    BaselineModel.tenant_id == t1_id, BaselineModel.is_active.is_(True)
                )
            )
            == 1
        )
        assert s.scalar(select(func.count()).where(JobModel.tenant_id == t1_id)) == 2
        assert s.scalar(select(func.count()).where(DecisionModel.tenant_id == t1_id)) >= 4

        audit = list_audit_events(session=s, tenant_id=t1_id)
        assert [e["seq"] for e in audit] == list(range(1, len(audit) + 1))
        for i in range(1, len(audit)):
            assert audit[i]["prev_hash"] == audit[i - 1]["event_hash"]

        passport = get_component_passport(
            session=s, tenant_id=t1_id, component_id=reg1.component_id
        )
        assert passport["active_baseline"]["id"] == str(dec2.baseline_id)
        detail = get_assessment_detail(
            session=s, tenant_id=t1_id, assessment_id=reg2.assessment_id
        )
        assert detail["status"] == "COMPLETED"
        verdicts = {d["verdict"] for d in detail["decisions"]}
        assert "REVIEW" in verdicts
        assert "ALLOW" in verdicts

        # Tenant isolation
        with pytest.raises(HTTPException) as exc:
            get_component_passport(session=s, tenant_id=t2_id, component_id=reg1.component_id)
        assert exc.value.status_code == 404
