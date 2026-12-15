"""Tests for Phase 8.1 Seven-Stage Assessment Pipeline."""

import uuid
from contextlib import contextmanager
from typing import Any

import pytest

from trustgate.adapters.base import build_evidence_block
from trustgate.analysis.pipeline import (
    AssessmentPipelineError,
    AssessmentPipelineInput,
    PipelineStage,
    run_assessment,
)
from trustgate.core.identity import ComponentType
from trustgate.core.models import (
    DecisionVerdict,
    EvidenceBlock,
    EvidenceProvenance,
    EvidenceStatus,
)
from trustgate.persistence.models_db import AssessmentModel, TenantModel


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


class _FakePipelineSession:
    def __init__(self, results: list[list[Any]]) -> None:
        self._results = list(results)
        self.added: list[Any] = []
        self.committed = 0
        self.rolled_back = 0

    def add(self, obj: Any) -> None:
        if getattr(obj, "id", None) is None:
            obj.id = uuid.uuid4()
        self.added.append(obj)

    def flush(self) -> None:
        return None

    def execute(self, stmt: Any) -> _FakeResult:
        items = self._results.pop(0) if self._results else []
        return _FakeResult(items)


class _SessionTracker:
    def __init__(self, sessions: list[_FakePipelineSession]) -> None:
        self._sessions = list(sessions)
        self.open_count = 0

    @contextmanager
    def factory(self):
        self.open_count += 1
        try:
            yield self._sessions.pop(0)
        finally:
            self.open_count -= 1


class _FakeOSV:
    def __init__(self, tracker: _SessionTracker, block: EvidenceBlock) -> None:
        self._tracker = tracker
        self._block = block

    def fetch(self, **kwargs: object) -> EvidenceBlock:
        assert self._tracker.open_count == 0, "DB session must not be open during external HTTP!"
        return self._block


class _FakePyPI:
    def __init__(self, tracker: _SessionTracker, block: EvidenceBlock) -> None:
        self._tracker = tracker
        self._block = block

    def fetch(self, **kwargs: object) -> EvidenceBlock:
        assert self._tracker.open_count == 0, "DB session must not be open during external HTTP!"
        return self._block


def test_pypi_pipeline_allow_and_no_open_db_during_http() -> None:
    tid = uuid.uuid4()
    aid = uuid.uuid4()
    cid = uuid.uuid4()
    vid = uuid.uuid4()
    assess = AssessmentModel(
        id=aid,
        tenant_id=tid,
        component_id=cid,
        component_version_id=vid,
        status="PENDING",
        stage="QUEUED",
    )
    tenant = TenantModel(id=tid, slug="t", name="T")

    read_sess = _FakePipelineSession([[assess], []])
    write_sess = _FakePipelineSession([[assess], [assess], [assess], [assess], [tenant], []])
    tracker = _SessionTracker([read_sess, write_sess])

    osv_ok = build_evidence_block(
        kind="osv_vulnerability_scan",
        source="https://api.osv.dev/v1/query",
        provenance=EvidenceProvenance.LIVE_EXTERNAL,
        status=EvidenceStatus.VERIFIED,
        data={"vulns": []},
    )
    pypi_ok = build_evidence_block(
        kind="pypi_registry_metadata",
        source="https://pypi.org/pypi/fastapi/0.115.0/json",
        provenance=EvidenceProvenance.LIVE_EXTERNAL,
        status=EvidenceStatus.VERIFIED,
        data={"package": "fastapi", "version": "0.115.0"},
    )

    res = run_assessment(
        input_data=AssessmentPipelineInput(
            tenant_id=tid,
            assessment_id=aid,
            component_id=cid,
            component_version_id=vid,
            component_type=ComponentType.PYPI_PACKAGE,
            source="FastAPI",
            submitted_version="0.115.0",
        ),
        session_factory=tracker.factory,
        osv_adapter=_FakeOSV(tracker, osv_ok),  # type: ignore[arg-type]
        pypi_adapter=_FakePyPI(tracker, pypi_ok),  # type: ignore[arg-type]
    )

    assert res.completed_stages == tuple(PipelineStage)
    assert res.decision.verdict == DecisionVerdict.ALLOW
    assert res.final_status == "COMPLETED"
    assert len(res.evidence_ids) == 2
    assert tracker.open_count == 0


def test_mcp_pipeline_sensitive_permission_triggers_review() -> None:
    tid = uuid.uuid4()
    aid = uuid.uuid4()
    cid = uuid.uuid4()
    vid = uuid.uuid4()
    assess = AssessmentModel(
        id=aid,
        tenant_id=tid,
        component_id=cid,
        component_version_id=vid,
        status="PENDING",
        stage="QUEUED",
    )
    tenant = TenantModel(id=tid, slug="t", name="T")

    read_sess = _FakePipelineSession([[assess], []])
    write_sess = _FakePipelineSession([[assess], [assess], [assess], [tenant], []])
    tracker = _SessionTracker([read_sess, write_sess])

    res = run_assessment(
        input_data=AssessmentPipelineInput(
            tenant_id=tid,
            assessment_id=aid,
            component_id=cid,
            component_version_id=vid,
            component_type=ComponentType.MCP_SERVER,
            source="FilesystemServer",
            mcp_config={"mcpServers": {"FilesystemServer": {"command": "node", "args": ["s.js"]}}},
            mcp_manifest={
                "tools": [
                    {
                        "name": "write_file",
                        "description": "Write a file",
                        "inputSchema": {
                            "type": "object",
                            "properties": {"path": {"type": "string"}},
                        },
                    }
                ]
            },
        ),
        session_factory=tracker.factory,
    )
    assert res.decision.verdict == DecisionVerdict.REVIEW
    assert "MCP_SENSITIVE_PERMISSION" in res.decision.rule_ids


def test_invalid_input_raises_before_finalization() -> None:
    tracker = _SessionTracker([])
    with pytest.raises(AssessmentPipelineError, match="submitted_version"):
        run_assessment(
            input_data=AssessmentPipelineInput(
                tenant_id=uuid.uuid4(),
                assessment_id=uuid.uuid4(),
                component_id=uuid.uuid4(),
                component_version_id=uuid.uuid4(),
                component_type=ComponentType.PYPI_PACKAGE,
                source="fastapi",
                submitted_version=None,
            ),
            session_factory=tracker.factory,
        )


def test_osv_critical_vulnerability_triggers_block() -> None:
    tid = uuid.uuid4()
    aid = uuid.uuid4()
    cid = uuid.uuid4()
    vid = uuid.uuid4()
    assess = AssessmentModel(
        id=aid,
        tenant_id=tid,
        component_id=cid,
        component_version_id=vid,
        status="PENDING",
        stage="QUEUED",
    )
    tenant = TenantModel(id=tid, slug="t", name="T")
    read_sess = _FakePipelineSession([[assess], []])
    write_sess = _FakePipelineSession([[assess], [assess], [assess], [assess], [tenant], []])
    tracker = _SessionTracker([read_sess, write_sess])

    osv_crit = build_evidence_block(
        kind="osv_vulnerability_scan",
        source="https://api.osv.dev/v1/query",
        provenance=EvidenceProvenance.LIVE_EXTERNAL,
        status=EvidenceStatus.VERIFIED,
        data={"vulns": [{"id": "CVE-2026-9999", "cvss_score": 9.8}]},
    )
    pypi_ok = build_evidence_block(
        kind="pypi_registry_metadata",
        source="https://pypi.org/pypi/fastapi/0.115.0/json",
        provenance=EvidenceProvenance.LIVE_EXTERNAL,
        status=EvidenceStatus.VERIFIED,
        data={"package": "fastapi", "version": "0.115.0"},
    )
    res = run_assessment(
        input_data=AssessmentPipelineInput(
            tenant_id=tid,
            assessment_id=aid,
            component_id=cid,
            component_version_id=vid,
            component_type=ComponentType.PYPI_PACKAGE,
            source="fastapi",
            submitted_version="0.115.0",
        ),
        session_factory=tracker.factory,
        osv_adapter=_FakeOSV(tracker, osv_crit),  # type: ignore[arg-type]
        pypi_adapter=_FakePyPI(tracker, pypi_ok),  # type: ignore[arg-type]
    )
    assert res.decision.verdict == DecisionVerdict.BLOCK
    assert "VULN_CRITICAL_CVSS" in res.decision.rule_ids


def test_provider_failure_preserves_failed_evidence_and_returns_review() -> None:
    tid = uuid.uuid4()
    aid = uuid.uuid4()
    cid = uuid.uuid4()
    vid = uuid.uuid4()
    assess = AssessmentModel(
        id=aid,
        tenant_id=tid,
        component_id=cid,
        component_version_id=vid,
        status="PENDING",
        stage="QUEUED",
    )
    tenant = TenantModel(id=tid, slug="t", name="T")
    read_sess = _FakePipelineSession([[assess], []])
    write_sess = _FakePipelineSession([[assess], [assess], [assess], [assess], [tenant], []])
    tracker = _SessionTracker([read_sess, write_sess])

    osv_fail = build_evidence_block(
        kind="osv_vulnerability_scan",
        source="https://api.osv.dev/v1/query",
        provenance=EvidenceProvenance.UNKNOWN,
        status=EvidenceStatus.FAILED,
        data={"package": "fastapi"},
        reason="OSV timeout",
    )
    pypi_ok = build_evidence_block(
        kind="pypi_registry_metadata",
        source="https://pypi.org/pypi/fastapi/0.115.0/json",
        provenance=EvidenceProvenance.LIVE_EXTERNAL,
        status=EvidenceStatus.VERIFIED,
        data={"package": "fastapi", "version": "0.115.0"},
    )
    res = run_assessment(
        input_data=AssessmentPipelineInput(
            tenant_id=tid,
            assessment_id=aid,
            component_id=cid,
            component_version_id=vid,
            component_type=ComponentType.PYPI_PACKAGE,
            source="fastapi",
            submitted_version="0.115.0",
        ),
        session_factory=tracker.factory,
        osv_adapter=_FakeOSV(tracker, osv_fail),  # type: ignore[arg-type]
        pypi_adapter=_FakePyPI(tracker, pypi_ok),  # type: ignore[arg-type]
    )
    assert res.decision.verdict == DecisionVerdict.REVIEW
    assert "MANDATORY_EVIDENCE_UNVERIFIED" in res.decision.rule_ids
    assert res.final_status == "COMPLETED"


def test_finalization_failure_rolls_back_and_propagates() -> None:
    tid = uuid.uuid4()
    aid = uuid.uuid4()
    cid = uuid.uuid4()
    vid = uuid.uuid4()
    assess = AssessmentModel(
        id=aid,
        tenant_id=tid,
        component_id=cid,
        component_version_id=vid,
        status="PENDING",
        stage="QUEUED",
    )

    # write_sess returns [] for TenantModel -> AuditEventRepository raises RepositoryError
    read_sess = _FakePipelineSession([[assess], []])
    write_sess = _FakePipelineSession([[assess], [assess], [assess], [assess], []])
    rolled_back = 0

    @contextmanager
    def txn_factory():
        nonlocal rolled_back
        sess = [read_sess, write_sess].pop(0) if read_sess._results else write_sess
        try:
            yield sess
        except Exception:
            rolled_back += 1
            raise

    # Use a 2-session list cleanly
    sessions = [read_sess, write_sess]

    @contextmanager
    def two_txn_factory():
        nonlocal rolled_back
        sess = sessions.pop(0)
        try:
            yield sess
        except Exception:
            rolled_back += 1
            raise

    osv_ok = build_evidence_block(
        kind="osv_vulnerability_scan",
        source="https://api.osv.dev/v1/query",
        provenance=EvidenceProvenance.LIVE_EXTERNAL,
        status=EvidenceStatus.VERIFIED,
        data={"vulns": []},
    )
    pypi_ok = build_evidence_block(
        kind="pypi_registry_metadata",
        source="https://pypi.org/pypi/fastapi/0.115.0/json",
        provenance=EvidenceProvenance.LIVE_EXTERNAL,
        status=EvidenceStatus.VERIFIED,
        data={"package": "fastapi", "version": "0.115.0"},
    )
    tracker = _SessionTracker([])
    with pytest.raises(Exception, match="Tenant not found"):
        run_assessment(
            input_data=AssessmentPipelineInput(
                tenant_id=tid,
                assessment_id=aid,
                component_id=cid,
                component_version_id=vid,
                component_type=ComponentType.PYPI_PACKAGE,
                source="fastapi",
                submitted_version="0.115.0",
            ),
            session_factory=two_txn_factory,
            osv_adapter=_FakeOSV(tracker, osv_ok),  # type: ignore[arg-type]
            pypi_adapter=_FakePyPI(tracker, pypi_ok),  # type: ignore[arg-type]
        )
    assert rolled_back == 1
