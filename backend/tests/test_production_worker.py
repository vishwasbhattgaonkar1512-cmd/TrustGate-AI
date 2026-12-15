"""Unit tests for A08 standalone production worker and tenant discovery."""

import threading
import uuid
from contextlib import contextmanager
from typing import Any

from trustgate.jobs.worker import run_worker_loop
from trustgate.persistence.repositories.tenants import TenantRepository


class _FakeScalars:
    def __init__(self, items: list[Any]) -> None:
        self._items = items

    def all(self) -> list[Any]:
        return self._items


class _FakeResult:
    def __init__(self, items: list[Any]) -> None:
        self._items = items

    def scalars(self) -> _FakeScalars:
        return _FakeScalars(self._items)


class _FakeSession:
    def __init__(self, items: list[Any]) -> None:
        self._items = items

    def execute(self, stmt: Any) -> _FakeResult:
        return _FakeResult(self._items)


def test_list_tenant_ids_returns_uuids() -> None:
    t1, t2 = uuid.uuid4(), uuid.uuid4()
    repo = TenantRepository(_FakeSession([t1, t2]))  # type: ignore[arg-type]
    assert repo.list_tenant_ids() == [t1, t2]


def test_run_worker_loop_handles_transient_error_and_stops(monkeypatch: Any) -> None:
    stop = threading.Event()
    calls = 0

    @contextmanager
    def _flaky_factory():
        nonlocal calls
        calls += 1
        if calls == 1:
            raise RuntimeError("transient db error")
        stop.set()
        yield _FakeSession([])

    run_worker_loop(session_factory=_flaky_factory, stop_event=stop, poll_interval_seconds=0.01)
    assert calls >= 2


def test_worker_remains_in_loop_until_stop_event_set() -> None:
    stop = threading.Event()
    polls = 0

    @contextmanager
    def _factory():
        nonlocal polls
        polls += 1
        if polls >= 3:
            stop.set()
        yield _FakeSession([])

    run_worker_loop(session_factory=_factory, stop_event=stop, poll_interval_seconds=0.01)
    assert polls == 3
    assert stop.is_set()


def test_claim_next_job_expires_final_attempt_running_jobs() -> None:
    from trustgate.persistence.repositories.jobs import JobRepository

    executed_stmts: list[Any] = []

    class _TrackingSession:
        def execute(self, stmt: Any) -> _FakeResult:
            executed_stmts.append(stmt)
            return _FakeResult([])

        def flush(self) -> None:
            pass

    class _ScalarNoneResult:
        def scalar_one_or_none(self) -> None:
            return None

    class _ClaimSession:
        def execute(self, stmt: Any) -> Any:
            executed_stmts.append(stmt)
            return _ScalarNoneResult()

        def flush(self) -> None:
            pass

    repo = JobRepository(_ClaimSession())  # type: ignore[arg-type]
    job = repo.claim_next_job(tenant_id=uuid.uuid4())
    assert job is None
    assert len(executed_stmts) == 2
    assert "UPDATE jobs SET status=:status, lease_expires_at=:lease_expires_at" in str(
        executed_stmts[0]
    )
