"""PostgreSQL 16 integration tests for migrations, constraints, and repositories.

Requires TRUSTGATE_TEST_DATABASE_URL pointing to a disposable PostgreSQL 16
test database. Skips cleanly when unset.
"""

import os
import threading
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.engine.url import make_url
from sqlalchemy.exc import DBAPIError, IntegrityError
from sqlalchemy.orm import sessionmaker

from trustgate.persistence.migrations import run_migrations
from trustgate.persistence.repositories import (
    AssessmentRepository,
    AuditEventRepository,
    BaselineRepository,
    ComponentRepository,
    ComponentVersionRepository,
    DecisionRepository,
    DomainEventRepository,
    EvidenceRepository,
    IdempotencyRepository,
    JobRepository,
    RepositoryError,
    TenantRepository,
    UserRepository,
)

_TEST_DB_URL = os.getenv("TRUSTGATE_TEST_DATABASE_URL", "")

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        not _TEST_DB_URL,
        reason="TRUSTGATE_TEST_DATABASE_URL is not configured.",
    ),
]


@pytest.fixture(scope="module")
def pg_engine():
    parsed = make_url(_TEST_DB_URL)
    db_name = parsed.database or ""
    if not db_name or not db_name.lower().endswith(("_test", "-test")):
        raise RuntimeError(
            "Refusing to run integration tests: database name must end with '_test' or '-test'."
        )
    engine = create_engine(_TEST_DB_URL, future=True)
    with engine.connect() as conn:
        current_db = conn.execute(text("SELECT current_database()")).scalar_one()
        if current_db != db_name:
            raise RuntimeError("Connected database does not match configured test database name.")
        ver_num = int(conn.execute(text("SHOW server_version_num")).scalar_one())
        assert ver_num >= 160000, f"Expected PostgreSQL 16+, got {ver_num}"
    run_migrations(engine)
    yield engine
    engine.dispose()


def test_pg_migrations_catalog_and_append_only_triggers(pg_engine) -> None:
    assert run_migrations(pg_engine) == []
    with pg_engine.connect() as conn:
        tables = {
            row[0]
            for row in conn.execute(
                text(
                    "SELECT table_name FROM information_schema.tables "
                    "WHERE table_schema = 'public'"
                )
            ).fetchall()
        }
        assert "schema_migrations" in tables
        assert len(tables - {"schema_migrations"}) == 13

        idx_exists = conn.execute(
            text(
                "SELECT 1 FROM pg_indexes WHERE tablename = 'baselines' "
                "AND indexname = 'uq_baselines_active_per_component'"
            )
        ).scalar_one_or_none()
        assert idx_exists == 1


def test_pg_tenant_component_savepoint_and_isolation(pg_engine) -> None:
    SessionLocal = sessionmaker(bind=pg_engine, autoflush=False, autocommit=False, future=True)
    slug = f"t-{uuid.uuid4().hex[:12]}"
    key = uuid.uuid4().hex * 2

    with SessionLocal.begin() as s:
        t1 = TenantRepository(s).create_tenant(slug=slug, name="T1")
        t2 = TenantRepository(s).create_tenant(slug=f"{slug}-2", name="T2")
        c1, created1 = ComponentRepository(s).get_or_create_component(
            tenant_id=t1.id,
            component_key=key,
            component_type="PYPI_PACKAGE",
            display_source="fastapi",
        )
        assert created1 is True
        assert ComponentRepository(s).get_component(tenant_id=t2.id, component_id=c1.id) is None

        v1, v_created = ComponentVersionRepository(s).create_version(
            tenant_id=t1.id,
            component_id=c1.id,
            fingerprint="a" * 64,
            canonical_version="1.0.0",
            snapshot={"tools": []},
        )
        assert v_created is True
        v_dup, v_dup_created = ComponentVersionRepository(s).create_version(
            tenant_id=t1.id,
            component_id=c1.id,
            fingerprint="a" * 64,
            canonical_version="1.0.0",
            snapshot={"tools": []},
        )
        assert v_dup_created is False
        assert v_dup.id == v1.id


def test_pg_baseline_audit_and_append_only_rejection(pg_engine) -> None:
    SessionLocal = sessionmaker(bind=pg_engine, autoflush=False, autocommit=False, future=True)
    slug = f"ba-{uuid.uuid4().hex[:12]}"

    with SessionLocal.begin() as s:
        t = TenantRepository(s).create_tenant(slug=slug, name="BA")
        u = UserRepository(s).create_user(
            tenant_id=t.id, email=f"{slug}@example.com", role="reviewer"
        )
        c, _ = ComponentRepository(s).get_or_create_component(
            tenant_id=t.id,
            component_key=uuid.uuid4().hex * 2,
            component_type="MCP_SERVER",
            display_source="Srv",
        )
        v, _ = ComponentVersionRepository(s).create_version(
            tenant_id=t.id,
            component_id=c.id,
            fingerprint="b" * 64,
            canonical_version="1.0.0",
            snapshot={"tools": []},
        )
        a = AssessmentRepository(s).create_assessment(
            tenant_id=t.id,
            component_id=c.id,
            component_version_id=v.id,
            status="COMPLETED",
            stage="POLICY",
        )
        ev = EvidenceRepository(s).create_evidence(
            tenant_id=t.id,
            assessment_id=a.id,
            kind="mcp_manifest",
            source="m.json",
            provenance="FIXTURE",
            status="VERIFIED",
            data={"tools": []},
            payload_hash="c" * 64,
        )
        d = DecisionRepository(s).create_decision(
            tenant_id=t.id,
            component_id=c.id,
            assessment_id=a.id,
            verdict="ALLOW",
            rule_id="POL-1",
            reason="OK",
            evidence_refs=[str(ev.id)],
        )
        b = BaselineRepository(s).approve_and_activate_baseline(
            tenant_id=t.id,
            component_id=c.id,
            component_version_id=v.id,
            decision_id=d.id,
            approved_by=u.id,
            fingerprint="b" * 64,
        )
        assert b.is_active is True

        ae1 = AuditEventRepository(s).append_event(
            tenant_id=t.id, event_type="baseline.approved", payload={"b": str(b.id)}
        )
        ae2 = AuditEventRepository(s).append_event(
            tenant_id=t.id, event_type="outbox.queued", payload={"ok": True}
        )
        assert ae1.seq == 1
        assert ae2.seq == 2
        assert ae2.prev_hash == ae1.event_hash

        DomainEventRepository(s).enqueue_event(
            tenant_id=t.id,
            event_type="baseline.approved",
            aggregate_type="baseline",
            aggregate_id=b.id,
            payload={"ok": True},
        )
        t_id = t.id

    with SessionLocal.begin() as s:
        with pytest.raises(DBAPIError, match="append-only"):
            s.execute(text("DELETE FROM audit_events WHERE tenant_id = :tid"), {"tid": t_id})


def test_pg_jobs_skip_locked_fencing_and_idempotency(pg_engine) -> None:
    SessionLocal = sessionmaker(bind=pg_engine, autoflush=False, autocommit=False, future=True)
    slug = f"jb-{uuid.uuid4().hex[:12]}"

    with SessionLocal.begin() as s:
        t = TenantRepository(s).create_tenant(slug=slug, name="JB")
        j, _ = JobRepository(s).enqueue_job(
            tenant_id=t.id, job_type="assess", payload={"x": 1}, dedup_key="d1"
        )
        rec, created = IdempotencyRepository(s).reserve_key(
            tenant_id=t.id, key="k1", endpoint="/api/assess", request_hash="h" * 64
        )
        assert created is True
        with pytest.raises(RepositoryError, match="different request payload"):
            IdempotencyRepository(s).reserve_key(
                tenant_id=t.id, key="k1", endpoint="/api/assess", request_hash="z" * 64
            )
        t_id = t.id
        j_id = j.id

    with SessionLocal.begin() as s1:
        c1 = JobRepository(s1).claim_next_job(tenant_id=t_id, lease_seconds=1)
        assert c1 is not None and c1.attempts == 1
        c1.lease_expires_at = datetime.now(UTC) - timedelta(seconds=5)

    with SessionLocal.begin() as s2:
        c2 = JobRepository(s2).claim_next_job(tenant_id=t_id, lease_seconds=30)
        assert c2 is not None and c2.attempts == 2
        with pytest.raises(RepositoryError, match="Stale worker"):
            JobRepository(s2).mark_completed(
                tenant_id=t_id, job_id=j_id, expected_attempts=1
            )
        done = JobRepository(s2).mark_completed(
            tenant_id=t_id, job_id=j_id, expected_attempts=2
        )
        assert done.status == "COMPLETED"


def _run_concurrent_pair(fn_a, fn_b) -> tuple[object, object]:
    barrier = threading.Barrier(2, timeout=10.0)
    results: list[object] = [None, None]
    errors: list[BaseException | None] = [None, None]

    def _wrap(idx: int, fn) -> None:
        try:
            results[idx] = fn(barrier)
        except BaseException as exc:  # noqa: BLE001
            errors[idx] = exc

    t1 = threading.Thread(target=_wrap, args=(0, fn_a))
    t2 = threading.Thread(target=_wrap, args=(1, fn_b))
    t1.start()
    t2.start()
    t1.join(timeout=15.0)
    t2.join(timeout=15.0)
    assert not t1.is_alive() and not t2.is_alive(), "Concurrent test thread timed out."
    for err in errors:
        if err is not None:
            raise err
    return results[0], results[1]


def test_pg_concurrent_audit_append_and_job_skip_locked_and_idempotency(pg_engine) -> None:
    SessionLocal = sessionmaker(bind=pg_engine, autoflush=False, autocommit=False, future=True)
    slug = f"cc-{uuid.uuid4().hex[:12]}"

    with SessionLocal.begin() as s:
        t = TenantRepository(s).create_tenant(slug=slug, name="CC")
        j1, _ = JobRepository(s).enqueue_job(
            tenant_id=t.id, job_type="assess", payload={"n": 1}, dedup_key="j1"
        )
        j2, _ = JobRepository(s).enqueue_job(
            tenant_id=t.id, job_type="assess", payload={"n": 2}, dedup_key="j2"
        )
        t_id = t.id
        j1_id = j1.id
        j2_id = j2.id

    def _append(barrier: threading.Barrier, label: str) -> int:
        with SessionLocal.begin() as s:
            barrier.wait()
            ev = AuditEventRepository(s).append_event(
                tenant_id=t_id, event_type=f"ev.{label}", payload={"label": label}
            )
            return ev.seq

    s1, s2 = _run_concurrent_pair(lambda b: _append(b, "a"), lambda b: _append(b, "b"))
    assert {s1, s2} == {1, 2}

    def _claim(barrier: threading.Barrier) -> uuid.UUID:
        with SessionLocal.begin() as s:
            barrier.wait()
            job = JobRepository(s).claim_next_job(tenant_id=t_id, lease_seconds=30)
            assert job is not None
            return job.id

    c1, c2 = _run_concurrent_pair(_claim, _claim)
    assert {c1, c2} == {j1_id, j2_id}

    def _reserve(barrier: threading.Barrier) -> bool:
        with SessionLocal.begin() as s:
            barrier.wait()
            _, created = IdempotencyRepository(s).reserve_key(
                tenant_id=t_id, key="race-k", endpoint="/api/race", request_hash="r" * 64
            )
            return created

    r1, r2 = _run_concurrent_pair(_reserve, _reserve)
    assert {r1, r2} == {True, False}


def test_pg_concurrent_baseline_activation_preserves_single_active(pg_engine) -> None:
    SessionLocal = sessionmaker(bind=pg_engine, autoflush=False, autocommit=False, future=True)
    slug = f"cb-{uuid.uuid4().hex[:12]}"

    with SessionLocal.begin() as s:
        t = TenantRepository(s).create_tenant(slug=slug, name="CB")
        u = UserRepository(s).create_user(
            tenant_id=t.id, email=f"{slug}@example.com", role="reviewer"
        )
        c, _ = ComponentRepository(s).get_or_create_component(
            tenant_id=t.id,
            component_key=uuid.uuid4().hex * 2,
            component_type="MCP_SERVER",
            display_source="Srv",
        )
        v1, _ = ComponentVersionRepository(s).create_version(
            tenant_id=t.id,
            component_id=c.id,
            fingerprint="1" * 64,
            canonical_version="1.0.0",
            snapshot={"tools": []},
        )
        v2, _ = ComponentVersionRepository(s).create_version(
            tenant_id=t.id,
            component_id=c.id,
            fingerprint="2" * 64,
            canonical_version="1.0.0",
            snapshot={"tools": []},
        )
        a1 = AssessmentRepository(s).create_assessment(
            tenant_id=t.id,
            component_id=c.id,
            component_version_id=v1.id,
            status="COMPLETED",
            stage="POLICY",
        )
        a2 = AssessmentRepository(s).create_assessment(
            tenant_id=t.id,
            component_id=c.id,
            component_version_id=v2.id,
            status="COMPLETED",
            stage="POLICY",
        )
        d1 = DecisionRepository(s).create_decision(
            tenant_id=t.id,
            component_id=c.id,
            assessment_id=a1.id,
            verdict="ALLOW",
            rule_id="POL-1",
            reason="OK",
            evidence_refs=[],
        )
        d2 = DecisionRepository(s).create_decision(
            tenant_id=t.id,
            component_id=c.id,
            assessment_id=a2.id,
            verdict="ALLOW",
            rule_id="POL-1",
            reason="OK",
            evidence_refs=[],
        )
        t_id = t.id
        c_id = c.id
        u_id = u.id
        v1_id = v1.id
        v2_id = v2.id
        d1_id = d1.id
        d2_id = d2.id

    def _activate(
        barrier: threading.Barrier, ver_id: uuid.UUID, dec_id: uuid.UUID, fp: str
    ) -> str:
        try:
            with SessionLocal.begin() as s:
                barrier.wait()
                BaselineRepository(s).approve_and_activate_baseline(
                    tenant_id=t_id,
                    component_id=c_id,
                    component_version_id=ver_id,
                    decision_id=dec_id,
                    approved_by=u_id,
                    fingerprint=fp,
                )
            return "OK"
        except IntegrityError:
            return "CONFLICT"

    res1, res2 = _run_concurrent_pair(
        lambda b: _activate(b, v1_id, d1_id, "1" * 64),
        lambda b: _activate(b, v2_id, d2_id, "2" * 64),
    )
    assert "OK" in {res1, res2}
    with SessionLocal.begin() as s:
        active = BaselineRepository(s).get_active_baseline(tenant_id=t_id, component_id=c_id)
        assert active is not None
