"""Unit and optional PostgreSQL integration tests for A07.2 migrations."""

import os

import pytest
from sqlalchemy import create_engine, text

from trustgate.persistence.migrations import (
    MIGRATION_ADVISORY_LOCK_KEY,
    MIGRATIONS,
    Migration,
    MigrationError,
    build_audit_role_privilege_sql,
    run_migrations,
    validate_migrations,
)


class _FakeResult:
    def __init__(self, rows: list[tuple[str, ...]] | None = None) -> None:
        self._rows = rows or []

    def fetchall(self) -> list[tuple[str, ...]]:
        return self._rows


class _FakeTxn:
    def __init__(self, conn: "_FakeConn") -> None:
        self._conn = conn

    def __enter__(self) -> "_FakeTxn":
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        if exc_type is not None:
            self._conn.rolled_back += 1
        else:
            self._conn.committed += 1


class _FakeConn:
    def __init__(self, applied: list[str] | None = None, fail_sql: str | None = None) -> None:
        self.executed: list[str] = []
        self.applied = applied or []
        self.fail_sql = fail_sql
        self.committed = 0
        self.rolled_back = 0

    def __enter__(self) -> "_FakeConn":
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        return None

    def begin(self) -> _FakeTxn:
        return _FakeTxn(self)

    def commit(self) -> None:
        self.committed += 1

    def rollback(self) -> None:
        self.rolled_back += 1

    def execute(self, stmt: object, params: dict[str, object] | None = None) -> _FakeResult:
        sql = str(stmt)
        self.executed.append(sql)
        if self.fail_sql and self.fail_sql in sql:
            raise RuntimeError("Simulated DDL failure")
        if "SELECT version FROM schema_migrations" in sql:
            return _FakeResult([(v,) for v in self.applied])
        return _FakeResult()


class _FakeEngine:
    def __init__(self, conn: _FakeConn) -> None:
        self._conn = conn

    def connect(self) -> _FakeConn:
        return self._conn


def test_migration_registry_and_initial_ddl_contents() -> None:
    validated = validate_migrations(MIGRATIONS)
    assert [m.version for m in validated] == ["0001", "0002", "0003", "0004"]
    assert "ALTER TABLE users ADD COLUMN IF NOT EXISTS password_hash TEXT;" in "\n".join(
        validated[1].statements
    )

    joined = "\n".join(validated[0].statements)
    for tbl in (
        "tenants",
        "users",
        "components",
        "component_versions",
        "assessments",
        "evidence_snapshots",
        "decisions",
        "baselines",
        "material_changes",
        "audit_events",
        "domain_events",
        "jobs",
        "idempotency_keys",
    ):
        assert f"CREATE TABLE {tbl}" in joined

    assert "uq_baselines_active_per_component" in joined
    assert "fk_components_current_version" in joined
    assert "trustgate_reject_mutation()" in joined
    assert "BEFORE TRUNCATE ON audit_events" in joined

    with pytest.raises(MigrationError, match="Duplicate"):
        validate_migrations(
            [
                Migration("0001", "a", ("SELECT 1",)),
                Migration("0001", "b", ("SELECT 1",)),
            ]
        )


def test_advisory_lock_skip_applied_and_rollback_on_failure() -> None:
    conn = _FakeConn(applied=["0001"])
    engine = _FakeEngine(conn)
    migs = (
        Migration("0001", "init", ("CREATE TABLE t1 (id INT)",)),
        Migration("0002", "second", ("CREATE TABLE t2 (id INT)",)),
    )
    applied = run_migrations(engine, migrations=migs, runtime_role=None)  # type: ignore[arg-type]
    assert applied == ["0002"]
    assert any("pg_advisory_lock" in s for s in conn.executed)
    assert any("pg_advisory_unlock" in s for s in conn.executed)
    assert not any("CREATE TABLE t1" in s for s in conn.executed)
    assert any("CREATE TABLE t2" in s for s in conn.executed)

    fail_conn = _FakeConn(fail_sql="BAD DDL")
    with pytest.raises(RuntimeError, match="Simulated DDL failure"):
        run_migrations(
            _FakeEngine(fail_conn),  # type: ignore[arg-type]
            migrations=(Migration("0001", "bad", ("BAD DDL",)),),
        )
    assert fail_conn.rolled_back >= 1
    assert any("pg_advisory_unlock" in s for s in fail_conn.executed)
    assert MIGRATION_ADVISORY_LOCK_KEY == 84729104213


def test_audit_role_privilege_sql_validation() -> None:
    revoke_sql, grant_sql = build_audit_role_privilege_sql("trustgate_app")
    assert "REVOKE UPDATE, DELETE, TRUNCATE ON TABLE audit_events FROM trustgate_app;" == revoke_sql
    assert "GRANT SELECT, INSERT ON TABLE audit_events TO trustgate_app;" == grant_sql

    with pytest.raises(MigrationError):
        build_audit_role_privilege_sql("bad; DROP TABLE audit_events;")


@pytest.mark.skipif(
    not os.getenv("TRUSTGATE_TEST_DATABASE_URL"),
    reason="TRUSTGATE_TEST_DATABASE_URL is not configured.",
)
def test_postgres_integration_migrations_and_append_only() -> None:
    url = os.environ["TRUSTGATE_TEST_DATABASE_URL"]
    engine = create_engine(url, future=True)
    run_migrations(engine)
    second = run_migrations(engine)
    assert second == []
    with engine.connect() as conn:
        recorded = conn.execute(
            text("SELECT version FROM schema_migrations WHERE version = '0001'")
        ).scalar_one_or_none()
        assert recorded == "0001"
        count = conn.execute(
            text(
                "SELECT count(*) FROM information_schema.tables "
                "WHERE table_schema = 'public' AND table_name != 'schema_migrations'"
            )
        ).scalar_one()
        assert count == 17
