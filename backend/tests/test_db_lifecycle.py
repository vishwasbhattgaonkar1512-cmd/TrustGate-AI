"""Tests for application-scoped SQLAlchemy engine and session lifecycle."""

from typing import Any

from fastapi.testclient import TestClient

import trustgate.api.main as main_mod
from trustgate.core.config import Settings, get_settings


class _FakeSession:
    def __init__(self) -> None:
        self.closed = False

    def __enter__(self) -> "_FakeSession":
        return self

    def __exit__(self, *args: object) -> None:
        self.closed = True

    def close(self) -> None:
        self.closed = True


class _FakeEngine:
    def __init__(self) -> None:
        self.disposed = False

    def dispose(self) -> None:
        self.disposed = True


def test_lifespan_reuses_engine_and_disposes_on_shutdown(monkeypatch: Any) -> None:
    created_engines: list[_FakeEngine] = []
    created_sessions: list[_FakeSession] = []

    def _fake_create_engine(url: str) -> _FakeEngine | None:
        if not url:
            return None
        eng = _FakeEngine()
        created_engines.append(eng)
        return eng

    def _fake_create_factory(engine: Any) -> Any:
        if engine is None:
            return None

        def _factory() -> _FakeSession:
            s = _FakeSession()
            created_sessions.append(s)
            return s

        return _factory

    monkeypatch.setattr(main_mod, "create_db_engine", _fake_create_engine)
    monkeypatch.setattr(main_mod, "create_session_factory", _fake_create_factory)
    main_mod.app.dependency_overrides[get_settings] = lambda: Settings(
        database_url="postgresql+psycopg://u:p@localhost:5432/db"
    )
    try:
        with TestClient(main_mod.app) as client:
            r1 = client.get("/api/health")
            r2 = client.get("/api/health")
            assert r1.status_code == 200
            assert r1.json()["database"] == "not_checked"
            assert r2.status_code == 200
        assert len(created_engines) == 1
        assert created_engines[0].disposed is True
    finally:
        main_mod.app.dependency_overrides.clear()


def test_lifespan_without_database_url_preserves_health() -> None:
    main_mod.app.dependency_overrides[get_settings] = lambda: Settings(database_url="")
    try:
        with TestClient(main_mod.app) as client:
            r = client.get("/api/health")
            assert r.status_code == 200
            assert r.json()["database"] == "not_checked"
    finally:
        main_mod.app.dependency_overrides.clear()
