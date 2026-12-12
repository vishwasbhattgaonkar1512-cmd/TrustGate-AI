"""PostgreSQL 16 integration tests for AssessmentWorker and OutboxDispatcher.

Requires TRUSTGATE_TEST_DATABASE_URL pointing to a disposable PostgreSQL 16
test database ending with '_test' or '-test'. Skips cleanly when unset.
"""

import os
import threading
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.engine.url import make_url
from sqlalchemy.orm import sessionmaker

from trustgate.events.dispatcher import OutboxDispatcher
from trustgate.jobs.worker import AssessmentWorker
from trustgate.persistence.migrations import run_migrations
from trustgate.persistence.repositories import (
    AssessmentRepository,
    ComponentRepository,
    ComponentVersionRepository,
    DomainEventRepository,
    IdempotencyRepository,
    JobRepository,
    RepositoryError,
    TenantRepository,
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


def _setup_assessment_fixture(SessionLocal, *, status: str = "PENDING"):
    slug = f"wk-{uuid.uuid4().hex[:12]}"
    with SessionLocal.begin() as s:
        t = TenantRepository(s).create_tenant(slug=slug, name="WK")
        c, _ = ComponentRepository(s).get_or_create_component(
            tenant_id=t.id,
            component_key=uuid.uuid4().hex * 2,
            component_type="PYPI_PACKAGE",
            display_source="fastapi",
        )
        v, _ = ComponentVersionRepository(s).create_version(
            tenant_id=t.id,
            component_id=c.id,
            fingerprint="a" * 64,
            canonical_version="1.0.0",
            snapshot={"tools": []},
        )
        a = AssessmentRepository(s).create_assessment(
            tenant_id=t.id,
            component_id=c.id,
            component_version_id=v.id,
            status=status,
            stage="DONE" if status == "COMPLETED" else "QUEUED",
        )
        return t.id, c.id, v.id, a.id


def test_pg_worker_concurrent_job_claiming_skip_locked(pg_engine) -> None:
    SessionLocal = sessionmaker(bind=pg_engine, autoflush=False, autocommit=False, future=True)
    tid, cid, vid, aid = _setup_assessment_fixture(SessionLocal)
    with SessionLocal.begin() as s:
        j1, _ = JobRepository(s).enqueue_job(
            tenant_id=tid, job_type="assess", payload={"n": 1}, dedup_key="w1"
        )
        j2, _ = JobRepository(s).enqueue_job(
            tenant_id=tid, job_type="assess", payload={"n": 2}, dedup_key="w2"
        )
        j1_id, j2_id = j1.id, j2.id

    barrier = threading.Barrier(2, timeout=10.0)
    claimed: list[uuid.UUID] = []
    errors: list[BaseException] = []

    def _claim() -> None:
        try:
            with SessionLocal.begin() as s:
                barrier.wait()
                job = JobRepository(s).claim_next_job(tenant_id=tid, lease_seconds=30)
                assert job is not None
                claimed.append(job.id)
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    t1 = threading.Thread(target=_claim)
    t2 = threading.Thread(target=_claim)
    t1.start()
    t2.start()
    t1.join(timeout=15.0)
    t2.join(timeout=15.0)
    assert not errors
    assert set(claimed) == {j1_id, j2_id}


def test_pg_worker_stale_fencing_after_lease_expiry(pg_engine) -> None:
    SessionLocal = sessionmaker(bind=pg_engine, autoflush=False, autocommit=False, future=True)
    tid, _, _, _ = _setup_assessment_fixture(SessionLocal)
    with SessionLocal.begin() as s:
        j, _ = JobRepository(s).enqueue_job(
            tenant_id=tid, job_type="assess", payload={}, dedup_key="fence"
        )
        j_id = j.id

    with SessionLocal.begin() as s1:
        c1 = JobRepository(s1).claim_next_job(tenant_id=tid, lease_seconds=1)
        assert c1 is not None and c1.attempts == 1
        c1.lease_expires_at = datetime.now(UTC) - timedelta(seconds=5)

    with SessionLocal.begin() as s2:
        c2 = JobRepository(s2).claim_next_job(tenant_id=tid, lease_seconds=30)
        assert c2 is not None and c2.attempts == 2
        with pytest.raises(RepositoryError, match="Stale worker"):
            JobRepository(s2).mark_completed(tenant_id=tid, job_id=j_id, expected_attempts=1)
        with pytest.raises(RepositoryError, match="Stale worker"):
            JobRepository(s2).mark_failed(tenant_id=tid, job_id=j_id, expected_attempts=1)
        done = JobRepository(s2).mark_completed(tenant_id=tid, job_id=j_id, expected_attempts=2)
        assert done.status == "COMPLETED"


def test_pg_worker_crash_before_mark_completed_replay_idempotency(pg_engine) -> None:
    SessionLocal = sessionmaker(bind=pg_engine, autoflush=False, autocommit=False, future=True)
    tid, cid, vid, aid = _setup_assessment_fixture(SessionLocal, status="COMPLETED")
    with SessionLocal.begin() as s:
        j, _ = JobRepository(s).enqueue_job(
            tenant_id=tid,
            job_type="run_assessment",
            payload={
                "tenant_id": str(tid),
                "assessment_id": str(aid),
                "component_id": str(cid),
                "component_version_id": str(vid),
                "component_type": "PYPI_PACKAGE",
                "source": "fastapi",
                "submitted_version": "0.115.0",
            },
            dedup_key="replay",
        )
        j_id = j.id

    pipeline_calls = 0

    def fake_pipeline(**kwargs: object) -> None:
        nonlocal pipeline_calls
        pipeline_calls += 1

    worker = AssessmentWorker(session_factory=SessionLocal.begin, pipeline_runner=fake_pipeline)
    assert worker.run_once(tenant_ids=[tid]) == 1
    assert pipeline_calls == 0

    with SessionLocal.begin() as s:
        final_job = JobRepository(s).get_job(tenant_id=tid, job_id=j_id)
        assert final_job is not None and final_job.status == "COMPLETED"


def test_pg_worker_retry_exhaustion_terminal_failed(pg_engine) -> None:
    SessionLocal = sessionmaker(bind=pg_engine, autoflush=False, autocommit=False, future=True)
    tid, cid, vid, aid = _setup_assessment_fixture(SessionLocal)
    with SessionLocal.begin() as s:
        j, _ = JobRepository(s).enqueue_job(
            tenant_id=tid,
            job_type="run_assessment",
            payload={
                "tenant_id": str(tid),
                "assessment_id": str(aid),
                "component_id": str(cid),
                "component_version_id": str(vid),
                "component_type": "PYPI_PACKAGE",
                "source": "fastapi",
                "submitted_version": "0.115.0",
            },
            dedup_key="retry-ex",
            max_attempts=2,
        )
        j_id = j.id

    def failing_pipeline(**kwargs: object) -> None:
        raise RuntimeError("Transient failure")

    worker = AssessmentWorker(session_factory=SessionLocal.begin, pipeline_runner=failing_pipeline)
    assert worker.run_once(tenant_ids=[tid]) == 1
    with SessionLocal.begin() as s:
        j1 = JobRepository(s).get_job(tenant_id=tid, job_id=j_id)
        assert j1 is not None and j1.status == "PENDING" and j1.attempts == 1
        j1.available_at = datetime.now(UTC) - timedelta(seconds=1)

    assert worker.run_once(tenant_ids=[tid]) == 1
    with SessionLocal.begin() as s:
        j2 = JobRepository(s).get_job(tenant_id=tid, job_id=j_id)
        assert j2 is not None and j2.status == "FAILED" and j2.attempts == 2


def test_pg_outbox_duplicate_delivery_persistent_idempotency(pg_engine) -> None:
    SessionLocal = sessionmaker(bind=pg_engine, autoflush=False, autocommit=False, future=True)
    tid, _, _, aid = _setup_assessment_fixture(SessionLocal)
    with SessionLocal.begin() as s:
        ev = DomainEventRepository(s).enqueue_event(
            tenant_id=tid,
            event_type="assessment.completed",
            aggregate_type="assessment",
            aggregate_id=aid,
            payload={"verdict": "ALLOW"},
        )
        ev_id = ev.id

    side_effects = 0

    def idempotent_handler(event_obj) -> None:
        nonlocal side_effects
        with SessionLocal.begin() as s:
            _, created = IdempotencyRepository(s).reserve_key(
                tenant_id=tid,
                key=f"outbox:{event_obj.id}",
                endpoint="outbox:assessment.completed",
                request_hash="h" * 64,
            )
            if created:
                side_effects += 1

    # Simulate crash after handler side effect but before mark_published
    with SessionLocal.begin() as s:
        events = DomainEventRepository(s).list_pending(tenant_id=tid)
        assert len(events) == 1
        idempotent_handler(events[0])

    dispatcher = OutboxDispatcher()
    dispatcher.register_handler("assessment.completed", idempotent_handler)
    assert dispatcher.dispatch_pending(tenant_id=tid, session_factory=SessionLocal.begin) == 1
    assert side_effects == 1

    with SessionLocal.begin() as s:
        stored = DomainEventRepository(s).get_event(tenant_id=tid, event_id=ev_id)
        assert stored is not None and stored.published_at is not None


def test_pg_worker_tenant_isolation_rejects_mismatched_payload_tenant(pg_engine) -> None:
    SessionLocal = sessionmaker(bind=pg_engine, autoflush=False, autocommit=False, future=True)
    tid_a, cid, vid, aid = _setup_assessment_fixture(SessionLocal)
    tid_b, _, _, _ = _setup_assessment_fixture(SessionLocal)
    with SessionLocal.begin() as s:
        j, _ = JobRepository(s).enqueue_job(
            tenant_id=tid_a,
            job_type="run_assessment",
            payload={
                "tenant_id": str(tid_b),
                "assessment_id": str(aid),
                "component_id": str(cid),
                "component_version_id": str(vid),
                "component_type": "PYPI_PACKAGE",
                "source": "fastapi",
                "submitted_version": "0.115.0",
            },
            dedup_key="mismatch",
            max_attempts=1,
        )
        j_id = j.id

    worker = AssessmentWorker(session_factory=SessionLocal.begin)
    assert worker.run_once(tenant_ids=[tid_a]) == 1
    with SessionLocal.begin() as s:
        j_after = JobRepository(s).get_job(tenant_id=tid_a, job_id=j_id)
        assert j_after is not None and j_after.status == "FAILED"
