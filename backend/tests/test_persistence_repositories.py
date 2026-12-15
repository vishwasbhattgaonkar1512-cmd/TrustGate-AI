"""Unit tests for A07.3.1 Tenant, User, Component, and Version repositories."""

import uuid
from typing import Any

import pytest

from trustgate.persistence.models_db import (
    ComponentModel,
    ComponentVersionModel,
    TenantModel,
    UserModel,
)
from trustgate.persistence.repositories.components import (
    ComponentRepository,
    ComponentVersionRepository,
)
from trustgate.persistence.repositories.tenants import (
    RepositoryError,
    TenantRepository,
    UserRepository,
)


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


class _FakeSavepoint:
    def __init__(self, session: "_FakeSession") -> None:
        self._session = session

    def __enter__(self) -> "_FakeSavepoint":
        self._session.savepoints_entered += 1
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self._session.savepoints_exited += 1


class _FakeSession:
    """In-memory fake SQLAlchemy Session verifying tenant scoping and no hidden commits."""

    def __init__(
        self,
        *,
        results: list[list[Any]] | None = None,
        fail_flush_exc: Exception | None = None,
    ) -> None:
        self.added: list[Any] = []
        self.flushed = 0
        self.committed = 0
        self.rolled_back = 0
        self.savepoints_entered = 0
        self.savepoints_exited = 0
        self.fail_flush_exc = fail_flush_exc
        self.executed_sql: list[str] = []
        self._results = list(results or [])

    def begin_nested(self) -> _FakeSavepoint:
        return _FakeSavepoint(self)

    def add(self, obj: Any) -> None:
        if getattr(obj, "id", None) is None:
            obj.id = uuid.uuid4()
        self.added.append(obj)

    def flush(self) -> None:
        self.flushed += 1
        if self.fail_flush_exc is not None:
            raise self.fail_flush_exc

    def commit(self) -> None:
        self.committed += 1

    def rollback(self) -> None:
        self.rolled_back += 1

    def execute(self, stmt: Any) -> _FakeResult:
        from sqlalchemy.dialects import postgresql

        self.executed_sql.append(str(stmt.compile(dialect=postgresql.dialect())))
        items = self._results.pop(0) if self._results else []
        return _FakeResult(items)


def test_tenant_and_user_repositories_no_hidden_commits() -> None:
    session = _FakeSession(results=[[], []])
    t_repo = TenantRepository(session)  # type: ignore[arg-type]
    tenant = t_repo.create_tenant(slug="logiclabs", name="LogicLabs")
    assert isinstance(tenant, TenantModel)
    assert session.flushed == 1
    assert session.committed == 0
    assert session.rolled_back == 0

    u_repo = UserRepository(session)  # type: ignore[arg-type]
    user = u_repo.create_user(tenant_id=tenant.id, email="vishwas@example.com", role="admin")
    assert isinstance(user, UserModel)
    assert user.tenant_id == tenant.id

    session2 = _FakeSession(results=[[user]])
    found = UserRepository(session2).get_user_by_email(  # type: ignore[arg-type]
        tenant_id=tenant.id, email="vishwas@example.com"
    )
    assert found is user
    assert "users.tenant_id" in session2.executed_sql[0]


def test_component_get_or_create_list_and_tenant_isolation() -> None:
    t1 = uuid.uuid4()
    t2 = uuid.uuid4()
    existing = ComponentModel(
        id=uuid.uuid4(),
        tenant_id=t1,
        component_key="a" * 64,
        component_type="PYPI_PACKAGE",
        display_source="fastapi",
    )

    s_create = _FakeSession(results=[[]])
    comp, created = ComponentRepository(s_create).get_or_create_component(  # type: ignore[arg-type]
        tenant_id=t1,
        component_key="a" * 64,
        component_type="PYPI_PACKAGE",
        display_source="fastapi",
    )
    assert created is True
    assert comp.tenant_id == t1
    assert s_create.committed == 0

    s_existing = _FakeSession(results=[[existing]])
    comp2, created2 = ComponentRepository(s_existing).get_or_create_component(  # type: ignore[arg-type]
        tenant_id=t1,
        component_key="a" * 64,
        component_type="PYPI_PACKAGE",
        display_source="fastapi",
    )
    assert created2 is False
    assert comp2 is existing

    s_other_tenant = _FakeSession(results=[[]])
    assert (
        ComponentRepository(s_other_tenant).get_component(  # type: ignore[arg-type]
            tenant_id=t2, component_id=existing.id
        )
        is None
    )
    assert "components.tenant_id" in s_other_tenant.executed_sql[0]


def test_component_version_registration_duplicate_fp_and_wrong_tenant_rejection() -> None:
    t1 = uuid.uuid4()
    comp = ComponentModel(
        id=uuid.uuid4(),
        tenant_id=t1,
        component_key="b" * 64,
        component_type="MCP_SERVER",
        display_source="FilesystemServer",
    )
    ver = ComponentVersionModel(
        id=uuid.uuid4(),
        tenant_id=t1,
        component_id=comp.id,
        fingerprint="c" * 64,
        canonical_version="1.0.0",
        snapshot={"tools": []},
    )

    # Wrong tenant -> Component not found
    s_wrong = _FakeSession(results=[[]])
    with pytest.raises(RepositoryError, match="Component not found"):
        ComponentVersionRepository(s_wrong).create_version(  # type: ignore[arg-type]
            tenant_id=uuid.uuid4(),
            component_id=comp.id,
            fingerprint="c" * 64,
            canonical_version="1.0.0",
            snapshot={"tools": []},
        )

    # Duplicate fingerprint returns existing (created=False)
    s_dup = _FakeSession(results=[[comp], [ver]])
    v_out, created = ComponentVersionRepository(s_dup).create_version(  # type: ignore[arg-type]
        tenant_id=t1,
        component_id=comp.id,
        fingerprint="c" * 64,
        canonical_version="1.0.0",
        snapshot={"tools": []},
    )
    assert created is False
    assert v_out is ver

    # set_current_version binds current_version_id when tenant+component match
    s_bind = _FakeSession(results=[[comp], [ver]])
    updated = ComponentVersionRepository(s_bind).set_current_version(  # type: ignore[arg-type]
        tenant_id=t1, component_id=comp.id, version_id=ver.id
    )
    assert updated.current_version_id == ver.id
    assert s_bind.committed == 0


def test_savepoint_recovery_and_unrelated_integrity_error_reraised() -> None:
    from sqlalchemy.exc import IntegrityError

    t1 = uuid.uuid4()
    existing = ComponentModel(
        id=uuid.uuid4(),
        tenant_id=t1,
        component_key="d" * 64,
        component_type="PYPI_PACKAGE",
        display_source="httpx",
    )
    conflict = IntegrityError("INSERT", {}, Exception("uq_components_tenant_key"))

    s_recover = _FakeSession(results=[[], [existing]], fail_flush_exc=conflict)
    comp, created = ComponentRepository(s_recover).get_or_create_component(  # type: ignore[arg-type]
        tenant_id=t1,
        component_key="d" * 64,
        component_type="PYPI_PACKAGE",
        display_source="httpx",
    )
    assert created is False
    assert comp is existing
    assert s_recover.savepoints_entered == 1
    assert s_recover.savepoints_exited == 1
    assert s_recover.committed == 0
    assert s_recover.rolled_back == 0

    s_reraises = _FakeSession(results=[[], []], fail_flush_exc=conflict)
    with pytest.raises(IntegrityError):
        ComponentRepository(s_reraises).get_or_create_component(  # type: ignore[arg-type]
            tenant_id=t1,
            component_key="d" * 64,
            component_type="PYPI_PACKAGE",
            display_source="httpx",
        )
    assert s_reraises.savepoints_exited == 1


def test_assessment_evidence_decision_and_material_change_repositories() -> None:
    from trustgate.persistence.models_db import (
        AssessmentModel,
        DecisionModel,
        EvidenceSnapshotModel,
        MaterialChangeModel,
    )
    from trustgate.persistence.repositories import (
        AssessmentRepository,
        DecisionRepository,
        EvidenceRepository,
        MaterialChangeRepository,
    )

    t1 = uuid.uuid4()
    comp_id = uuid.uuid4()
    ver_id = uuid.uuid4()
    ver = ComponentVersionModel(
        id=ver_id,
        tenant_id=t1,
        component_id=comp_id,
        fingerprint="e" * 64,
        canonical_version="1.0.0",
        snapshot={"tools": []},
    )

    # Create assessment
    s_assess = _FakeSession(results=[[ver]])
    assess = AssessmentRepository(s_assess).create_assessment(  # type: ignore[arg-type]
        tenant_id=t1,
        component_id=comp_id,
        component_version_id=ver_id,
        status="RUNNING",
        stage="EVIDENCE",
    )
    assert isinstance(assess, AssessmentModel)
    assert assess.tenant_id == t1
    assert s_assess.committed == 0

    # Wrong-tenant assessment creation rejected
    with pytest.raises(RepositoryError, match="Component version not found"):
        AssessmentRepository(_FakeSession(results=[[]])).create_assessment(  # type: ignore[arg-type]
            tenant_id=uuid.uuid4(),
            component_id=comp_id,
            component_version_id=ver_id,
            status="RUNNING",
            stage="EVIDENCE",
        )

    # Append-only EvidenceRepository
    assert not hasattr(EvidenceRepository, "update_evidence")
    assert not hasattr(EvidenceRepository, "delete_evidence")
    s_ev = _FakeSession(results=[[assess]])
    ev = EvidenceRepository(s_ev).create_evidence(  # type: ignore[arg-type]
        tenant_id=t1,
        assessment_id=assess.id,
        kind="mcp_manifest",
        source="manifest.json",
        provenance="FIXTURE",
        status="VERIFIED",
        data={"tools": []},
        payload_hash="f" * 64,
    )
    assert isinstance(ev, EvidenceSnapshotModel)
    assert s_ev.committed == 0

    # Append-only DecisionRepository
    assert not hasattr(DecisionRepository, "update_decision")
    assert not hasattr(DecisionRepository, "delete_decision")
    s_dec = _FakeSession(results=[[assess]])
    dec = DecisionRepository(s_dec).create_decision(  # type: ignore[arg-type]
        tenant_id=t1,
        component_id=comp_id,
        assessment_id=assess.id,
        verdict="REVIEW",
        rule_id="POL-MCP-001",
        reason="Requires human review",
        evidence_refs=[str(ev.id)],
    )
    assert isinstance(dec, DecisionModel)
    assert dec.verdict == "REVIEW"
    assert s_dec.committed == 0

    # Append-only MaterialChangeRepository
    assert not hasattr(MaterialChangeRepository, "update_material_change")
    assert not hasattr(MaterialChangeRepository, "delete_material_change")
    s_mc = _FakeSession(results=[[assess]])
    mc = MaterialChangeRepository(s_mc).create_material_change(  # type: ignore[arg-type]
        tenant_id=t1,
        component_id=comp_id,
        assessment_id=assess.id,
        materiality="SIGNIFICANT",
        reassessment_scope="PERMISSION_REASSESSMENT",
        changes=[{"path": "tools.read_file.description"}],
    )
    assert isinstance(mc, MaterialChangeModel)
    assert s_mc.committed == 0


def test_baseline_activation_and_audit_hash_chain() -> None:
    from trustgate.persistence.models_db import (
        AuditEventModel,
        BaselineModel,
        DecisionModel,
    )
    from trustgate.persistence.repositories import (
        AuditEventRepository,
        BaselineRepository,
    )

    t1 = uuid.uuid4()
    comp_id = uuid.uuid4()
    ver_id = uuid.uuid4()
    dec_id = uuid.uuid4()
    user_id = uuid.uuid4()

    ver = ComponentVersionModel(
        id=ver_id,
        tenant_id=t1,
        component_id=comp_id,
        fingerprint="a" * 64,
        canonical_version="1.0.0",
        snapshot={"tools": []},
    )
    dec = DecisionModel(
        id=dec_id,
        tenant_id=t1,
        component_id=comp_id,
        assessment_id=uuid.uuid4(),
        verdict="ALLOW",
        rule_id="POL-001",
        reason="Approved",
        evidence_refs=[],
    )
    user = UserModel(id=user_id, tenant_id=t1, email="rev@example.com", role="reviewer")
    prev_baseline = BaselineModel(
        id=uuid.uuid4(),
        tenant_id=t1,
        component_id=comp_id,
        component_version_id=uuid.uuid4(),
        decision_id=uuid.uuid4(),
        approved_by=user_id,
        fingerprint="b" * 64,
        is_active=True,
    )

    s_base = _FakeSession(results=[[ver], [dec], [user], [prev_baseline]])
    new_b = BaselineRepository(s_base).approve_and_activate_baseline(  # type: ignore[arg-type]
        tenant_id=t1,
        component_id=comp_id,
        component_version_id=ver_id,
        decision_id=dec_id,
        approved_by=user_id,
        fingerprint="a" * 64,
    )
    assert prev_baseline.is_active is False
    assert prev_baseline.superseded_at is not None
    assert new_b.is_active is True
    assert s_base.committed == 0

    # Audit genesis + chained event
    assert not hasattr(AuditEventRepository, "update_event")
    assert not hasattr(AuditEventRepository, "delete_event")
    tenant = TenantModel(id=t1, slug="logiclabs", name="LogicLabs")
    s_audit1 = _FakeSession(results=[[tenant], []])
    ev1 = AuditEventRepository(s_audit1).append_event(  # type: ignore[arg-type]
        tenant_id=t1,
        event_type="baseline.approved",
        payload={"token": "SECRET_999", "baseline_id": str(new_b.id)},
        actor_id=user_id,
    )
    assert isinstance(ev1, AuditEventModel)
    assert ev1.seq == 1
    assert ev1.prev_hash is None
    assert "SECRET_999" not in str(ev1.payload)
    assert "FOR UPDATE" in s_audit1.executed_sql[0].upper()

    s_audit2 = _FakeSession(results=[[tenant], [ev1]])
    ev2 = AuditEventRepository(s_audit2).append_event(  # type: ignore[arg-type]
        tenant_id=t1,
        event_type="component.updated",
        payload={"ok": True},
    )
    assert ev2.seq == 2
    assert ev2.prev_hash == ev1.event_hash
    assert ev2.event_hash != ev1.event_hash
    assert s_audit2.committed == 0


def test_outbox_jobs_and_idempotency_repositories() -> None:
    from trustgate.persistence.models_db import (
        DomainEventModel,
        IdempotencyKeyModel,
        JobModel,
    )
    from trustgate.persistence.repositories import (
        DomainEventRepository,
        IdempotencyRepository,
        JobRepository,
    )

    t1 = uuid.uuid4()
    agg_id = uuid.uuid4()

    # Outbox
    s_out = _FakeSession(results=[[]])
    ev = DomainEventRepository(s_out).enqueue_event(  # type: ignore[arg-type]
        tenant_id=t1,
        event_type="assessment.completed",
        aggregate_type="assessment",
        aggregate_id=agg_id,
        payload={"status": "DONE"},
    )
    assert isinstance(ev, DomainEventModel)
    assert ev.published_at is None
    assert s_out.committed == 0

    s_pub = _FakeSession(results=[[ev]])
    pub = DomainEventRepository(s_pub).mark_published(  # type: ignore[arg-type]
        tenant_id=t1, event_id=ev.id
    )
    assert pub.published_at is not None

    # Jobs: enqueue, claim (SKIP LOCKED), retry, complete
    s_job_new = _FakeSession(results=[[]])
    job, created = JobRepository(s_job_new).enqueue_job(  # type: ignore[arg-type]
        tenant_id=t1, job_type="assess_component", payload={"id": "1"}, dedup_key="k1"
    )
    assert created is True
    assert isinstance(job, JobModel)

    s_claim = _FakeSession(results=[[], [job]])
    claimed = JobRepository(s_claim).claim_next_job(  # type: ignore[arg-type]
        tenant_id=t1, lease_seconds=30
    )
    assert claimed is job
    assert claimed.status == "RUNNING"
    assert claimed.attempts == 1
    assert claimed.lease_expires_at is not None
    assert "SKIP LOCKED" in s_claim.executed_sql[1].upper()

    s_fail = _FakeSession(results=[[job]])
    retried = JobRepository(s_fail).mark_failed(  # type: ignore[arg-type]
        tenant_id=t1, job_id=job.id, expected_attempts=1
    )
    assert retried is job
    fail_sql = s_fail.executed_sql[0].upper()
    assert "UPDATE JOBS" in fail_sql
    assert "JOBS.TENANT_ID" in fail_sql
    assert "JOBS.STATUS" in fail_sql
    assert "JOBS.ATTEMPTS" in fail_sql
    assert "RETURNING" in fail_sql

    # Stale worker with expected_attempts=1 gets 0 rows -> rejected for both complete and fail
    s_stale_comp = _FakeSession(results=[[]])
    with pytest.raises(RepositoryError, match="Stale worker"):
        JobRepository(s_stale_comp).mark_completed(  # type: ignore[arg-type]
            tenant_id=t1, job_id=job.id, expected_attempts=1
        )
    assert "UPDATE JOBS" in s_stale_comp.executed_sql[0].upper()
    assert "RETURNING" in s_stale_comp.executed_sql[0].upper()

    s_stale_fail = _FakeSession(results=[[]])
    with pytest.raises(RepositoryError, match="Stale worker"):
        JobRepository(s_stale_fail).mark_failed(  # type: ignore[arg-type]
            tenant_id=t1, job_id=job.id, expected_attempts=1
        )
    assert "UPDATE JOBS" in s_stale_fail.executed_sql[0].upper()

    s_comp = _FakeSession(results=[[job]])
    completed = JobRepository(s_comp).mark_completed(  # type: ignore[arg-type]
        tenant_id=t1, job_id=job.id, expected_attempts=2
    )
    assert completed is job
    comp_sql = s_comp.executed_sql[0].upper()
    assert "UPDATE JOBS" in comp_sql
    assert "JOBS.ATTEMPTS" in comp_sql
    assert "RETURNING" in comp_sql

    # Idempotency: reserve, replay, conflict
    s_idem = _FakeSession(results=[[]])
    rec, idem_created = IdempotencyRepository(s_idem).reserve_key(  # type: ignore[arg-type]
        tenant_id=t1, key="req-1", endpoint="/api/components", request_hash="h" * 64
    )
    assert idem_created is True
    assert isinstance(rec, IdempotencyKeyModel)

    s_idem_conflict = _FakeSession(results=[[rec]])
    with pytest.raises(RepositoryError, match="different request payload"):
        IdempotencyRepository(s_idem_conflict).reserve_key(  # type: ignore[arg-type]
            tenant_id=t1, key="req-1", endpoint="/api/components", request_hash="x" * 64
        )
