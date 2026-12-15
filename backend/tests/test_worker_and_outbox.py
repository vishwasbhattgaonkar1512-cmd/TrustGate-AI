"""Tests for Phase 8.2 OutboxDispatcher and AssessmentWorker."""

import threading
import uuid
from contextlib import contextmanager
from typing import Any

import pytest

from trustgate.events.dispatcher import OutboxDispatcher, OutboxDispatchError
from trustgate.jobs.worker import AssessmentWorker, compute_retry_delay_seconds
from trustgate.persistence.models_db import AssessmentModel, DomainEventModel, JobModel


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
        self.executed: list[str] = []

    def flush(self) -> None:
        return None

    def execute(self, stmt: Any) -> _FakeResult:
        self.executed.append(str(stmt))
        items = self._results.pop(0) if self._results else []
        return _FakeResult(items)


def _make_factory(sessions: list[_FakeSession]):
    @contextmanager
    def _factory():
        yield sessions.pop(0)

    return _factory


def test_outbox_dispatcher_success_failure_and_unknown_event() -> None:
    tid = uuid.uuid4()
    ev = DomainEventModel(
        id=uuid.uuid4(),
        tenant_id=tid,
        event_type="assessment.completed",
        aggregate_type="assessment",
        aggregate_id=uuid.uuid4(),
        payload={"ok": True},
    )

    seen: list[uuid.UUID] = []
    dispatcher = OutboxDispatcher()
    dispatcher.register_handler("assessment.completed", lambda e: seen.append(e.id))

    factory = _make_factory([_FakeSession([[ev]]), _FakeSession([[ev]])])
    count = dispatcher.dispatch_pending(tenant_id=tid, session_factory=factory)
    assert count == 1
    assert seen == [ev.id]
    assert ev.published_at is not None

    # Unknown event raises OutboxDispatchError without silently discarding
    ev_unk = DomainEventModel(
        id=uuid.uuid4(),
        tenant_id=tid,
        event_type="unknown.event",
        aggregate_type="x",
        aggregate_id=uuid.uuid4(),
        payload={},
    )
    with pytest.raises(OutboxDispatchError, match="Unsupported domain event"):
        dispatcher.dispatch_pending(
            tenant_id=tid, session_factory=_make_factory([_FakeSession([[ev_unk]])])
        )


def test_worker_retry_backoff_and_completed_assessment_guard() -> None:
    assert compute_retry_delay_seconds(1) == 5
    assert compute_retry_delay_seconds(2) == 10
    assert compute_retry_delay_seconds(10, max_seconds=300) == 300

    tid = uuid.uuid4()
    aid = uuid.uuid4()
    cid = uuid.uuid4()
    vid = uuid.uuid4()
    job = JobModel(
        id=uuid.uuid4(),
        tenant_id=tid,
        job_type="run_assessment",
        status="PENDING",
        attempts=0,
        max_attempts=3,
        payload={
            "tenant_id": str(tid),
            "assessment_id": str(aid),
            "component_id": str(cid),
            "component_version_id": str(vid),
            "component_type": "PYPI_PACKAGE",
            "source": "fastapi",
            "submitted_version": "0.115.0",
        },
    )
    completed_assess = AssessmentModel(
        id=aid,
        tenant_id=tid,
        component_id=cid,
        component_version_id=vid,
        status="COMPLETED",
        stage="DONE",
    )

    pipeline_calls = 0

    def fake_pipeline(**kwargs: object) -> None:
        nonlocal pipeline_calls
        pipeline_calls += 1

    # 1. claim -> 2. check assessment (already COMPLETED) -> 3. mark_completed -> 4. next claim None
    sessions = [
        _FakeSession([[], [job]]),
        _FakeSession([[completed_assess]]),
        _FakeSession([[job]]),
        _FakeSession([[], []]),
    ]
    worker = AssessmentWorker(
        session_factory=_make_factory(sessions),
        pipeline_runner=fake_pipeline,
    )
    processed = worker.run_once(tenant_ids=[tid])
    assert processed == 1
    assert pipeline_calls == 0


def test_worker_graceful_shutdown() -> None:
    stop = threading.Event()
    stop.set()
    worker = AssessmentWorker(session_factory=_make_factory([]))
    worker.run_forever(tenant_ids_provider=lambda: [], stop_event=stop, poll_interval_seconds=0.01)
