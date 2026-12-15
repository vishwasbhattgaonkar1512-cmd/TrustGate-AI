"""Tests for A07.1 SQLAlchemy 2 ORM models and PostgreSQL DDL compilation."""

from sqlalchemy import DateTime, ForeignKeyConstraint, UniqueConstraint
from sqlalchemy.dialects import postgresql
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import configure_mappers
from sqlalchemy.schema import CreateIndex, CreateTable

from trustgate.persistence.models_db import (
    AssessmentModel,
    AuditEventModel,
    Base,
    BaselineModel,
    ComponentVersionModel,
    DecisionModel,
    EvidenceSnapshotModel,
    IdempotencyKeyModel,
    JobModel,
)

EXPECTED_TABLES = {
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
}


def test_exactly_13_governance_tables_registered() -> None:
    configure_mappers()
    expected = EXPECTED_TABLES | {
        "projects",
        "project_imports",
        "dependency_edges",
        "policy_versions",
    }
    assert set(Base.metadata.tables.keys()) == expected
    assert len(Base.metadata.tables) == 17
    assert {"projects", "project_imports", "dependency_edges"}.issubset(
        set(Base.metadata.tables.keys())
    )


def test_all_tenant_owned_tables_have_tenant_id_and_uuid_pk_and_tz_timestamps() -> None:
    for name, table in Base.metadata.tables.items():
        pk_cols = list(table.primary_key.columns)
        assert len(pk_cols) == 1
        assert isinstance(pk_cols[0].type, UUID)
        if name != "tenants":
            assert "tenant_id" in table.c
            assert isinstance(table.c.tenant_id.type, UUID)
        for col in table.columns:
            if col.name.endswith("_at"):
                assert isinstance(col.type, DateTime)
                assert col.type.timezone is True


def test_composite_tenant_foreign_keys_and_jsonb_columns() -> None:
    assess_fks = [
        c for c in AssessmentModel.__table__.constraints if isinstance(c, ForeignKeyConstraint)
    ]
    assert any(
        [col.name for col in fk.columns] == ["tenant_id", "component_id", "component_version_id"]
        for fk in assess_fks
    )

    ev_fks = [
        c
        for c in EvidenceSnapshotModel.__table__.constraints
        if isinstance(c, ForeignKeyConstraint)
    ]
    assert any([col.name for col in fk.columns] == ["tenant_id", "assessment_id"] for fk in ev_fks)

    dec_fks = [
        c for c in DecisionModel.__table__.constraints if isinstance(c, ForeignKeyConstraint)
    ]
    assert any([col.name for col in fk.columns] == ["tenant_id", "assessment_id"] for fk in dec_fks)

    assert isinstance(ComponentVersionModel.__table__.c.snapshot.type, JSONB)
    assert isinstance(EvidenceSnapshotModel.__table__.c.data.type, JSONB)
    assert isinstance(DecisionModel.__table__.c.evidence_refs.type, JSONB)


def test_partial_unique_baseline_index_and_audit_and_job_and_idempotency_constraints() -> None:
    dialect = postgresql.dialect()

    baseline_indexes = {idx.name: idx for idx in BaselineModel.__table__.indexes}
    assert "uq_baselines_active_per_component" in baseline_indexes
    idx = baseline_indexes["uq_baselines_active_per_component"]
    idx_ddl = str(CreateIndex(idx).compile(dialect=dialect))
    assert "UNIQUE" in idx_ddl.upper()
    assert "is_active = true" in idx_ddl

    audit_uqs = [
        c for c in AuditEventModel.__table__.constraints if isinstance(c, UniqueConstraint)
    ]
    assert any([col.name for col in uq.columns] == ["tenant_id", "seq"] for uq in audit_uqs)

    idem_uqs = [
        c for c in IdempotencyKeyModel.__table__.constraints if isinstance(c, UniqueConstraint)
    ]
    assert any(
        [col.name for col in uq.columns] == ["tenant_id", "key", "endpoint"] for uq in idem_uqs
    )

    assert {"dedup_key", "attempts", "max_attempts", "available_at", "lease_expires_at"}.issubset(
        JobModel.__table__.c.keys()
    )

    for table in Base.metadata.tables.values():
        ddl = str(CreateTable(table).compile(dialect=dialect))
        assert f"CREATE TABLE {table.name}" in ddl
