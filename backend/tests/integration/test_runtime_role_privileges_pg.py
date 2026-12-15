"""PostgreSQL integration tests verifying least-privilege grants for trustgate_app."""

from __future__ import annotations

import os
import uuid

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.exc import DBAPIError, ProgrammingError
from sqlalchemy.orm import Session

from trustgate.persistence.migrations import (
    IMMUTABLE_TABLES,
    MUTABLE_TABLES,
    apply_runtime_role_privileges,
    run_migrations,
)
from trustgate.persistence.models_db import (
    AssessmentModel,
    AuditEventModel,
    ComponentModel,
    ComponentVersionModel,
    DecisionModel,
    EvidenceSnapshotModel,
    TenantModel,
)
from trustgate.persistence.repositories.jobs import JobRepository
from trustgate.persistence.repositories.tenants import TenantRepository

_MIGRATOR_URL = os.environ.get("TRUSTGATE_TEST_DATABASE_URL", "")
_APP_URL = os.environ.get("TRUSTGATE_TEST_APP_DATABASE_URL", "")


@pytest.fixture(scope="module")
def app_engine():
    if not _MIGRATOR_URL or not _APP_URL:
        pytest.skip("TRUSTGATE_TEST_DATABASE_URL and TRUSTGATE_TEST_APP_DATABASE_URL are required.")
    migrator_engine = create_engine(_MIGRATOR_URL)
    apply_runtime_role_privileges(migrator_engine, runtime_role="trustgate_app")
    migrator_engine.dispose()

    engine = create_engine(_APP_URL)
    yield engine
    engine.dispose()


def test_pg_runtime_role_attributes_and_least_privilege(app_engine) -> None:
    with app_engine.connect() as conn:
        role = (
            conn.execute(
                text(
                    "SELECT rolname, rolsuper, rolcreatedb, rolcreaterole "
                    "FROM pg_roles WHERE rolname = current_user"
                )
            )
            .mappings()
            .one()
        )
        assert role["rolname"] == "trustgate_app"
        assert role["rolsuper"] is False
        assert role["rolcreatedb"] is False
        assert role["rolcreaterole"] is False

        # schema_migrations must be completely inaccessible to runtime role
        for stmt in (
            "SELECT count(*) FROM schema_migrations",
            "INSERT INTO schema_migrations (version, name) VALUES ('9999', 'bad')",
            "UPDATE schema_migrations SET name = 'bad' WHERE false",
            "DELETE FROM schema_migrations WHERE false",
            "TRUNCATE TABLE schema_migrations",
        ):
            with pytest.raises(ProgrammingError):
                conn.execute(text(stmt))
            conn.rollback()

        # Runtime role cannot CREATE in public schema
        with pytest.raises(ProgrammingError):
            conn.execute(text("CREATE TABLE public._unauth_test (id int)"))
        conn.rollback()

        # Immutable tables: SELECT allowed; UPDATE, DELETE, TRUNCATE denied
        for table in IMMUTABLE_TABLES:
            conn.execute(text(f"SELECT count(*) FROM {table}"))
            conn.rollback()
            for stmt in (
                f"UPDATE {table} SET id = id WHERE false",
                f"DELETE FROM {table} WHERE false",
                f"TRUNCATE TABLE {table}",
            ):
                with pytest.raises(ProgrammingError):
                    conn.execute(text(stmt))
                conn.rollback()

        # Mutable tables: SELECT allowed; DELETE, TRUNCATE denied
        for table in MUTABLE_TABLES:
            conn.execute(text(f"SELECT count(*) FROM {table}"))
            conn.rollback()
            for stmt in (
                f"DELETE FROM {table} WHERE false",
                f"TRUNCATE TABLE {table}",
            ):
                with pytest.raises(ProgrammingError):
                    conn.execute(text(stmt))
                conn.rollback()


def test_pg_runtime_role_worker_job_lifecycle(app_engine) -> None:
    slug = f"priv-test-{uuid.uuid4().hex[:8]}"
    with Session(app_engine) as session:
        tenant = TenantRepository(session).create_tenant(slug=slug, name="Priv Test")
        job, created = JobRepository(session).enqueue_job(
            tenant_id=tenant.id,
            job_type="run_assessment",
            payload={"test": True},
        )
        assert created is True
        claimed = JobRepository(session).claim_next_job(tenant_id=tenant.id, lease_seconds=30)
        assert claimed is not None
        assert claimed.id == job.id
        failed = JobRepository(session).mark_failed(
            tenant_id=tenant.id,
            job_id=job.id,
            expected_attempts=1,
            retry_delay_seconds=5,
        )
        assert failed.status == "PENDING"
        session.rollback()


def test_pg_run_migrations_single_connection_pool_no_deadlock() -> None:
    if not _MIGRATOR_URL:
        pytest.skip("TRUSTGATE_TEST_DATABASE_URL is required.")
    engine = create_engine(_MIGRATOR_URL, pool_size=1, max_overflow=0)
    try:
        applied = run_migrations(engine, runtime_role="trustgate_app")
        assert isinstance(applied, list)
    finally:
        engine.dispose()


def test_pg_trigger_protections_block_immutable_mutations() -> None:
    if not _MIGRATOR_URL:
        pytest.skip("TRUSTGATE_TEST_DATABASE_URL is required.")
    engine = create_engine(_MIGRATOR_URL)
    try:
        with Session(engine) as session:
            tenant = TenantModel(
                slug=f"trig-{uuid.uuid4().hex[:8]}",
                name="Trigger Test",
            )
            session.add(tenant)
            session.flush()

            comp = ComponentModel(
                tenant_id=tenant.id,
                component_key=f"trig-comp-{uuid.uuid4().hex[:8]}",
                component_type="MCP_SERVER",
                display_source="trigger-test-component",
            )
            session.add(comp)
            session.flush()

            ver = ComponentVersionModel(
                tenant_id=tenant.id,
                component_id=comp.id,
                submitted_version="1.0.0",
                fingerprint="a" * 64,
                canonical_version="1.0.0",
                snapshot={},
            )
            session.add(ver)
            session.flush()

            assess = AssessmentModel(
                tenant_id=tenant.id,
                component_id=comp.id,
                component_version_id=ver.id,
                status="PENDING",
                stage="QUEUED",
            )
            session.add(assess)
            session.flush()

            audit = AuditEventModel(
                tenant_id=tenant.id,
                seq=1,
                event_type="trigger.test",
                actor_id=None,
                payload={},
                prev_hash=None,
                event_hash="0" * 64,
            )
            evidence = EvidenceSnapshotModel(
                tenant_id=tenant.id,
                assessment_id=assess.id,
                kind="STATIC_ANALYSIS",
                source="trigger-test",
                provenance="FIXTURE",
                status="PASSED",
                data={},
                payload_hash="b" * 64,
            )
            decision = DecisionModel(
                tenant_id=tenant.id,
                component_id=comp.id,
                assessment_id=assess.id,
                verdict="ALLOW",
                rule_id="trigger-test-rule",
                reason="trigger test",
                evidence_refs=[],
            )
            session.add_all([audit, evidence, decision])
            session.flush()

            for table, row_id in (
                ("audit_events", audit.id),
                ("evidence_snapshots", evidence.id),
                ("decisions", decision.id),
            ):
                for stmt in (
                    f"UPDATE {table} SET id = id WHERE id = :row_id",
                    f"DELETE FROM {table} WHERE id = :row_id",
                ):
                    with pytest.raises(DBAPIError) as exc_info:
                        with session.begin_nested():
                            session.execute(text(stmt), {"row_id": row_id})
                    assert getattr(exc_info.value.orig, "sqlstate", None) == "P0001"
                    count = session.execute(
                        text(f"SELECT count(*) FROM {table} WHERE id = :row_id"),
                        {"row_id": row_id},
                    ).scalar_one()
                    assert count == 1

            for table, row_id in (
                ("audit_events", audit.id),
                ("evidence_snapshots", evidence.id),
                ("decisions", decision.id),
            ):
                with pytest.raises(DBAPIError) as exc_info:
                    with session.begin_nested():
                        session.execute(text(f"TRUNCATE TABLE {table} CASCADE"))
                assert getattr(exc_info.value.orig, "sqlstate", None) == "P0001"
                count = session.execute(
                    text(f"SELECT count(*) FROM {table} WHERE id = :row_id"),
                    {"row_id": row_id},
                ).scalar_one()
                assert count == 1

            session.rollback()
    finally:
        engine.dispose()


def test_pg_expired_final_attempt_job_becomes_failed(app_engine) -> None:
    from datetime import UTC, datetime, timedelta

    from trustgate.persistence.models_db import JobModel

    with Session(app_engine) as session:
        t1 = TenantRepository(session).create_tenant(
            slug=f"exp1-{uuid.uuid4().hex[:8]}", name="Expired Tenant 1"
        )
        t2 = TenantRepository(session).create_tenant(
            slug=f"exp2-{uuid.uuid4().hex[:8]}", name="Expired Tenant 2"
        )
        expired_at = datetime.now(UTC) - timedelta(seconds=60)
        j1 = JobModel(
            tenant_id=t1.id,
            job_type="run_assessment",
            status="RUNNING",
            attempts=3,
            max_attempts=3,
            lease_expires_at=expired_at,
            payload={},
        )
        j2 = JobModel(
            tenant_id=t2.id,
            job_type="run_assessment",
            status="RUNNING",
            attempts=3,
            max_attempts=3,
            lease_expires_at=expired_at,
            payload={},
        )
        session.add_all([j1, j2])
        session.flush()

        claimed = JobRepository(session).claim_next_job(tenant_id=t1.id, lease_seconds=30)
        assert claimed is None

        session.refresh(j1)
        session.refresh(j2)
        assert j1.status == "FAILED"
        assert j1.lease_expires_at is None
        assert j2.status == "RUNNING"
        assert j2.lease_expires_at is not None
        session.rollback()
