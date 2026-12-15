"""Lightweight, versioned PostgreSQL migration engine for TrustGate AI.

Purpose:
    Apply ordered, immutable SQL migrations using PostgreSQL session-level
    advisory locking, atomic per-migration transactions, and append-only
    trigger protections for evidence_snapshots, decisions, and audit_events.

Limitations:
    PostgreSQL superusers and table owners can bypass triggers and GRANT/REVOKE
    restrictions. Runtime application roles must be separate from the migration
    owner role and granted SELECT, INSERT only on audit_events.
"""

import re
from collections.abc import Sequence
from dataclasses import dataclass

from sqlalchemy import Connection, Engine, text

MIGRATION_ADVISORY_LOCK_KEY = 84729104213

_ROLE_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,62}$")

_SCHEMA_MIGRATIONS_DDL = """
CREATE TABLE IF NOT EXISTS schema_migrations (
    version VARCHAR(64) PRIMARY KEY,
    name VARCHAR(255) NOT NULL,
    applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
""".strip()

_INITIAL_GOVERNANCE_STATEMENTS: tuple[str, ...] = (
    """
    CREATE TABLE tenants (
        id UUID NOT NULL,
        slug VARCHAR(128) NOT NULL,
        name VARCHAR(255) NOT NULL,
        created_at TIMESTAMPTZ NOT NULL,
        PRIMARY KEY (id),
        UNIQUE (slug)
    );
    """.strip(),
    """
    CREATE TABLE users (
        id UUID NOT NULL,
        tenant_id UUID NOT NULL,
        email VARCHAR(320) NOT NULL,
        role VARCHAR(64) NOT NULL,
        created_at TIMESTAMPTZ NOT NULL,
        PRIMARY KEY (id),
        CONSTRAINT uq_users_tenant_email UNIQUE (tenant_id, email),
        CONSTRAINT uq_users_tenant_id UNIQUE (tenant_id, id),
        FOREIGN KEY (tenant_id) REFERENCES tenants (id) ON DELETE RESTRICT
    );
    """.strip(),
    """
    CREATE TABLE components (
        id UUID NOT NULL,
        tenant_id UUID NOT NULL,
        component_key VARCHAR(64) NOT NULL,
        component_type VARCHAR(64) NOT NULL,
        display_source TEXT NOT NULL,
        current_version_id UUID,
        created_at TIMESTAMPTZ NOT NULL,
        PRIMARY KEY (id),
        CONSTRAINT uq_components_tenant_key UNIQUE (tenant_id, component_key),
        CONSTRAINT uq_components_tenant_id UNIQUE (tenant_id, id),
        FOREIGN KEY (tenant_id) REFERENCES tenants (id) ON DELETE RESTRICT
    );
    """.strip(),
    """
    CREATE TABLE component_versions (
        id UUID NOT NULL,
        tenant_id UUID NOT NULL,
        component_id UUID NOT NULL,
        submitted_version VARCHAR(128),
        fingerprint VARCHAR(64) NOT NULL,
        canonical_version VARCHAR(32) NOT NULL,
        snapshot JSONB NOT NULL,
        created_at TIMESTAMPTZ NOT NULL,
        PRIMARY KEY (id),
        CONSTRAINT uq_component_versions_comp_fp UNIQUE (component_id, fingerprint),
        CONSTRAINT uq_component_versions_tenant_id UNIQUE (tenant_id, id),
        CONSTRAINT uq_component_versions_tenant_comp_id UNIQUE (tenant_id, component_id, id),
        FOREIGN KEY (tenant_id) REFERENCES tenants (id) ON DELETE RESTRICT,
        CONSTRAINT fk_component_versions_tenant_comp
            FOREIGN KEY (tenant_id, component_id)
            REFERENCES components (tenant_id, id) ON DELETE RESTRICT
    );
    """.strip(),
    """
    ALTER TABLE components
        ADD CONSTRAINT fk_components_current_version
        FOREIGN KEY (tenant_id, id, current_version_id)
        REFERENCES component_versions (tenant_id, component_id, id)
        DEFERRABLE INITIALLY DEFERRED;
    """.strip(),
    """
    CREATE TABLE assessments (
        id UUID NOT NULL,
        tenant_id UUID NOT NULL,
        component_id UUID NOT NULL,
        component_version_id UUID NOT NULL,
        status VARCHAR(64) NOT NULL,
        stage VARCHAR(64) NOT NULL,
        created_at TIMESTAMPTZ NOT NULL,
        updated_at TIMESTAMPTZ NOT NULL,
        PRIMARY KEY (id),
        CONSTRAINT uq_assessments_tenant_id UNIQUE (tenant_id, id),
        CONSTRAINT uq_assessments_tenant_comp_id UNIQUE (tenant_id, component_id, id),
        FOREIGN KEY (tenant_id) REFERENCES tenants (id) ON DELETE RESTRICT,
        CONSTRAINT fk_assessments_tenant_comp
            FOREIGN KEY (tenant_id, component_id)
            REFERENCES components (tenant_id, id) ON DELETE RESTRICT,
        CONSTRAINT fk_assessments_tenant_comp_version
            FOREIGN KEY (tenant_id, component_id, component_version_id)
            REFERENCES component_versions (tenant_id, component_id, id) ON DELETE RESTRICT
    );
    """.strip(),
    """
    CREATE TABLE evidence_snapshots (
        id UUID NOT NULL,
        tenant_id UUID NOT NULL,
        assessment_id UUID NOT NULL,
        kind VARCHAR(128) NOT NULL,
        source TEXT NOT NULL,
        provenance VARCHAR(64) NOT NULL,
        status VARCHAR(64) NOT NULL,
        data JSONB NOT NULL,
        reason TEXT,
        payload_hash VARCHAR(64) NOT NULL,
        retrieved_at TIMESTAMPTZ NOT NULL,
        PRIMARY KEY (id),
        FOREIGN KEY (tenant_id) REFERENCES tenants (id) ON DELETE RESTRICT,
        CONSTRAINT fk_evidence_tenant_assessment
            FOREIGN KEY (tenant_id, assessment_id)
            REFERENCES assessments (tenant_id, id) ON DELETE RESTRICT
    );
    """.strip(),
    """
    CREATE TABLE decisions (
        id UUID NOT NULL,
        tenant_id UUID NOT NULL,
        component_id UUID NOT NULL,
        assessment_id UUID NOT NULL,
        verdict VARCHAR(16) NOT NULL,
        rule_id VARCHAR(128) NOT NULL,
        reason TEXT NOT NULL,
        evidence_refs JSONB NOT NULL,
        created_at TIMESTAMPTZ NOT NULL,
        PRIMARY KEY (id),
        CONSTRAINT uq_decisions_tenant_id UNIQUE (tenant_id, id),
        CONSTRAINT uq_decisions_tenant_comp_id UNIQUE (tenant_id, component_id, id),
        CONSTRAINT ck_decisions_verdict CHECK (verdict IN ('ALLOW', 'REVIEW', 'BLOCK')),
        FOREIGN KEY (tenant_id) REFERENCES tenants (id) ON DELETE RESTRICT,
        CONSTRAINT fk_decisions_tenant_assessment
            FOREIGN KEY (tenant_id, assessment_id)
            REFERENCES assessments (tenant_id, id) ON DELETE RESTRICT,
        CONSTRAINT fk_decisions_tenant_comp
            FOREIGN KEY (tenant_id, component_id)
            REFERENCES components (tenant_id, id) ON DELETE RESTRICT
    );
    """.strip(),
    """
    CREATE TABLE baselines (
        id UUID NOT NULL,
        tenant_id UUID NOT NULL,
        component_id UUID NOT NULL,
        component_version_id UUID NOT NULL,
        decision_id UUID NOT NULL,
        approved_by UUID NOT NULL,
        fingerprint VARCHAR(64) NOT NULL,
        is_active BOOLEAN NOT NULL,
        approved_at TIMESTAMPTZ NOT NULL,
        superseded_at TIMESTAMPTZ,
        PRIMARY KEY (id),
        FOREIGN KEY (tenant_id) REFERENCES tenants (id) ON DELETE RESTRICT,
        CONSTRAINT fk_baselines_tenant_comp
            FOREIGN KEY (tenant_id, component_id)
            REFERENCES components (tenant_id, id) ON DELETE RESTRICT,
        CONSTRAINT fk_baselines_tenant_comp_version
            FOREIGN KEY (tenant_id, component_id, component_version_id)
            REFERENCES component_versions (tenant_id, component_id, id) ON DELETE RESTRICT,
        CONSTRAINT fk_baselines_tenant_comp_decision
            FOREIGN KEY (tenant_id, component_id, decision_id)
            REFERENCES decisions (tenant_id, component_id, id) ON DELETE RESTRICT,
        CONSTRAINT fk_baselines_tenant_user
            FOREIGN KEY (tenant_id, approved_by)
            REFERENCES users (tenant_id, id) ON DELETE RESTRICT
    );
    """.strip(),
    """
    CREATE UNIQUE INDEX uq_baselines_active_per_component
        ON baselines (tenant_id, component_id)
        WHERE is_active = true;
    """.strip(),
    """
    CREATE TABLE material_changes (
        id UUID NOT NULL,
        tenant_id UUID NOT NULL,
        component_id UUID NOT NULL,
        assessment_id UUID NOT NULL,
        materiality VARCHAR(32) NOT NULL,
        reassessment_scope VARCHAR(64) NOT NULL,
        changes JSONB NOT NULL,
        created_at TIMESTAMPTZ NOT NULL,
        PRIMARY KEY (id),
        FOREIGN KEY (tenant_id) REFERENCES tenants (id) ON DELETE RESTRICT,
        CONSTRAINT fk_material_changes_tenant_comp
            FOREIGN KEY (tenant_id, component_id)
            REFERENCES components (tenant_id, id) ON DELETE RESTRICT,
        CONSTRAINT fk_material_changes_tenant_assessment
            FOREIGN KEY (tenant_id, assessment_id)
            REFERENCES assessments (tenant_id, id) ON DELETE RESTRICT
    );
    """.strip(),
    """
    CREATE TABLE audit_events (
        id UUID NOT NULL,
        tenant_id UUID NOT NULL,
        seq INTEGER NOT NULL,
        event_type VARCHAR(128) NOT NULL,
        actor_id UUID,
        payload JSONB NOT NULL,
        prev_hash VARCHAR(64),
        event_hash VARCHAR(64) NOT NULL,
        created_at TIMESTAMPTZ NOT NULL,
        PRIMARY KEY (id),
        CONSTRAINT uq_audit_events_tenant_seq UNIQUE (tenant_id, seq),
        FOREIGN KEY (tenant_id) REFERENCES tenants (id) ON DELETE RESTRICT
    );
    """.strip(),
    """
    CREATE TABLE domain_events (
        id UUID NOT NULL,
        tenant_id UUID NOT NULL,
        event_type VARCHAR(128) NOT NULL,
        aggregate_type VARCHAR(64) NOT NULL,
        aggregate_id UUID NOT NULL,
        payload JSONB NOT NULL,
        created_at TIMESTAMPTZ NOT NULL,
        published_at TIMESTAMPTZ,
        PRIMARY KEY (id),
        FOREIGN KEY (tenant_id) REFERENCES tenants (id) ON DELETE RESTRICT
    );
    """.strip(),
    """
    CREATE INDEX ix_domain_events_unpublished
        ON domain_events (published_at, created_at);
    """.strip(),
    """
    CREATE TABLE jobs (
        id UUID NOT NULL,
        tenant_id UUID NOT NULL,
        job_type VARCHAR(128) NOT NULL,
        dedup_key VARCHAR(255),
        status VARCHAR(32) NOT NULL,
        attempts INTEGER NOT NULL,
        max_attempts INTEGER NOT NULL,
        payload JSONB NOT NULL,
        available_at TIMESTAMPTZ NOT NULL,
        lease_expires_at TIMESTAMPTZ,
        created_at TIMESTAMPTZ NOT NULL,
        PRIMARY KEY (id),
        CONSTRAINT uq_jobs_tenant_dedup UNIQUE (tenant_id, dedup_key),
        FOREIGN KEY (tenant_id) REFERENCES tenants (id) ON DELETE RESTRICT
    );
    """.strip(),
    """
    CREATE INDEX ix_jobs_poll ON jobs (status, available_at);
    """.strip(),
    """
    CREATE TABLE idempotency_keys (
        id UUID NOT NULL,
        tenant_id UUID NOT NULL,
        key VARCHAR(255) NOT NULL,
        endpoint VARCHAR(255) NOT NULL,
        request_hash VARCHAR(64) NOT NULL,
        response_status INTEGER,
        response_body JSONB,
        created_at TIMESTAMPTZ NOT NULL,
        PRIMARY KEY (id),
        CONSTRAINT uq_idempotency_tenant_key_endpoint UNIQUE (tenant_id, key, endpoint),
        FOREIGN KEY (tenant_id) REFERENCES tenants (id) ON DELETE RESTRICT
    );
    """.strip(),
    """
    CREATE OR REPLACE FUNCTION trustgate_reject_mutation()
    RETURNS trigger AS $$
    BEGIN
        RAISE EXCEPTION 'Table % is append-only; % is prohibited', TG_TABLE_NAME, TG_OP;
    END;
    $$ LANGUAGE plpgsql;
    """.strip(),
    """
    CREATE TRIGGER trg_evidence_snapshots_no_update_delete
        BEFORE UPDATE OR DELETE ON evidence_snapshots
        FOR EACH ROW EXECUTE FUNCTION trustgate_reject_mutation();
    """.strip(),
    """
    CREATE TRIGGER trg_evidence_snapshots_no_truncate
        BEFORE TRUNCATE ON evidence_snapshots
        FOR EACH STATEMENT EXECUTE FUNCTION trustgate_reject_mutation();
    """.strip(),
    """
    CREATE TRIGGER trg_decisions_no_update_delete
        BEFORE UPDATE OR DELETE ON decisions
        FOR EACH ROW EXECUTE FUNCTION trustgate_reject_mutation();
    """.strip(),
    """
    CREATE TRIGGER trg_decisions_no_truncate
        BEFORE TRUNCATE ON decisions
        FOR EACH STATEMENT EXECUTE FUNCTION trustgate_reject_mutation();
    """.strip(),
    """
    CREATE TRIGGER trg_audit_events_no_update_delete
        BEFORE UPDATE OR DELETE ON audit_events
        FOR EACH ROW EXECUTE FUNCTION trustgate_reject_mutation();
    """.strip(),
    """
    CREATE TRIGGER trg_audit_events_no_truncate
        BEFORE TRUNCATE ON audit_events
        FOR EACH STATEMENT EXECUTE FUNCTION trustgate_reject_mutation();
    """.strip(),
)


@dataclass(frozen=True)
class Migration:
    """Immutable versioned SQL migration."""

    version: str
    name: str
    statements: tuple[str, ...]


_PROJECT_IMPORTS_STATEMENTS: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS projects (
        id UUID PRIMARY KEY,
        tenant_id UUID NOT NULL REFERENCES tenants(id),
        name TEXT NOT NULL,
        slug TEXT NOT NULL,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        CONSTRAINT uq_projects_tenant_slug UNIQUE (tenant_id, slug),
        CONSTRAINT uq_projects_tenant_id UNIQUE (tenant_id, id)
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS project_imports (
        id UUID PRIMARY KEY,
        tenant_id UUID NOT NULL REFERENCES tenants(id),
        project_id UUID NOT NULL,
        archive_sha256 CHAR(64) NOT NULL,
        processing_state TEXT NOT NULL,
        result_status TEXT,
        file_inventory JSONB NOT NULL DEFAULT '[]'::jsonb,
        warnings JSONB NOT NULL DEFAULT '[]'::jsonb,
        failure_reason TEXT,
        created_by UUID NOT NULL,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        completed_at TIMESTAMPTZ,
        CONSTRAINT uq_project_imports_tenant_id UNIQUE (tenant_id, id),
        CONSTRAINT fk_project_imports_project
            FOREIGN KEY (tenant_id, project_id) REFERENCES projects(tenant_id, id),
        CONSTRAINT fk_project_imports_creator
            FOREIGN KEY (tenant_id, created_by) REFERENCES users(tenant_id, id),
        CONSTRAINT ck_project_imports_state CHECK (
            processing_state IN ('QUEUED', 'RUNNING', 'COMPLETED', 'FAILED')
        ),
        CONSTRAINT ck_project_imports_result CHECK (
            (processing_state IN ('QUEUED', 'RUNNING') AND result_status IS NULL)
            OR (processing_state IN ('COMPLETED', 'FAILED')
                AND result_status IN ('COMPLETE', 'PARTIAL', 'FAILED'))
        )
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS dependency_edges (
        id UUID PRIMARY KEY,
        tenant_id UUID NOT NULL REFERENCES tenants(id),
        project_import_id UUID NOT NULL,
        source_component_id UUID NOT NULL,
        target_component_id UUID NOT NULL,
        source_version_id UUID,
        target_version_id UUID,
        relationship_type TEXT NOT NULL,
        scope TEXT NOT NULL DEFAULT 'default',
        source_file TEXT NOT NULL,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        CONSTRAINT fk_dep_edges_import
            FOREIGN KEY (tenant_id, project_import_id) REFERENCES project_imports(tenant_id, id),
        CONSTRAINT fk_dep_edges_src_comp
            FOREIGN KEY (tenant_id, source_component_id) REFERENCES components(tenant_id, id),
        CONSTRAINT fk_dep_edges_tgt_comp
            FOREIGN KEY (tenant_id, target_component_id) REFERENCES components(tenant_id, id),
        CONSTRAINT fk_dep_edges_src_ver
            FOREIGN KEY (tenant_id, source_version_id)
            REFERENCES component_versions(tenant_id, id),
        CONSTRAINT fk_dep_edges_tgt_ver
            FOREIGN KEY (tenant_id, target_version_id)
            REFERENCES component_versions(tenant_id, id)
    );
    """,
    (
        "CREATE INDEX IF NOT EXISTS ix_project_imports_tenant_project "
        "ON project_imports (tenant_id, project_id);"
    ),
    (
        "CREATE INDEX IF NOT EXISTS ix_dep_edges_tenant_import "
        "ON dependency_edges (tenant_id, project_import_id);"
    ),
)

_POLICY_VERSIONS_STATEMENTS: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS policy_versions (
        id UUID PRIMARY KEY,
        policy_key TEXT NOT NULL,
        version_tag TEXT NOT NULL,
        policy_scope TEXT NOT NULL,
        tenant_id UUID REFERENCES tenants(id) ON DELETE RESTRICT,
        ruleset_hash CHAR(64) NOT NULL,
        ruleset_snapshot JSONB NOT NULL,
        canonical_version TEXT NOT NULL,
        evaluator_version TEXT NOT NULL,
        evaluator_build_hash CHAR(64) NOT NULL,
        created_by UUID REFERENCES users(id) ON DELETE RESTRICT,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        CONSTRAINT uq_policy_versions_tenant_id UNIQUE (tenant_id, id),
        CONSTRAINT ck_policy_versions_scope_tenant CHECK (
            (policy_scope = 'system' AND tenant_id IS NULL)
            OR (policy_scope = 'tenant' AND tenant_id IS NOT NULL)
        )
    );
    """,
    """
    CREATE UNIQUE INDEX IF NOT EXISTS uq_policy_versions_system
        ON policy_versions (policy_key, version_tag)
        WHERE policy_scope = 'system';
    """,
    """
    CREATE UNIQUE INDEX IF NOT EXISTS uq_policy_versions_tenant
        ON policy_versions (tenant_id, policy_key, version_tag)
        WHERE policy_scope = 'tenant';
    """,
    """
    CREATE OR REPLACE FUNCTION prevent_policy_versions_mutation()
    RETURNS TRIGGER AS $$
    BEGIN
        RAISE EXCEPTION 'policy_versions is immutable';
    END;
    $$ LANGUAGE plpgsql;
    """,
    "DROP TRIGGER IF EXISTS trg_policy_versions_row_immutable ON policy_versions;",
    """
    CREATE TRIGGER trg_policy_versions_row_immutable
        BEFORE UPDATE OR DELETE ON policy_versions
        FOR EACH ROW EXECUTE FUNCTION prevent_policy_versions_mutation();
    """,
    "DROP TRIGGER IF EXISTS trg_policy_versions_stmt_immutable ON policy_versions;",
    """
    CREATE TRIGGER trg_policy_versions_stmt_immutable
        BEFORE TRUNCATE ON policy_versions
        FOR EACH STATEMENT EXECUTE FUNCTION prevent_policy_versions_mutation();
    """,
    """
    ALTER TABLE assessments
        ADD COLUMN IF NOT EXISTS policy_version_id UUID
        REFERENCES policy_versions(id) ON DELETE RESTRICT;
    """,
    """
    CREATE OR REPLACE FUNCTION enforce_assessment_policy_tenant_scope()
    RETURNS TRIGGER AS $$
    DECLARE
        v_scope TEXT;
        v_tenant UUID;
    BEGIN
        IF NEW.policy_version_id IS NULL THEN
            RETURN NEW;
        END IF;
        SELECT policy_scope, tenant_id INTO v_scope, v_tenant
        FROM policy_versions
        WHERE id = NEW.policy_version_id
        FOR KEY SHARE;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'Referenced policy_version_id does not exist';
        END IF;
        IF v_scope = 'tenant' AND v_tenant IS DISTINCT FROM NEW.tenant_id THEN
            RAISE EXCEPTION 'Cross-tenant policy_version_id reference forbidden';
        END IF;
        RETURN NEW;
    END;
    $$ LANGUAGE plpgsql;
    """,
    "DROP TRIGGER IF EXISTS trg_assessments_policy_tenant_scope ON assessments;",
    """
    CREATE TRIGGER trg_assessments_policy_tenant_scope
        AFTER INSERT OR UPDATE ON assessments
        FOR EACH ROW EXECUTE FUNCTION enforce_assessment_policy_tenant_scope();
    """,
)

MIGRATIONS: tuple[Migration, ...] = (
    Migration(
        version="0001",
        name="initial_governance_schema",
        statements=_INITIAL_GOVERNANCE_STATEMENTS,
    ),
    Migration(
        version="0002",
        name="add_user_password_hash",
        statements=("ALTER TABLE users ADD COLUMN IF NOT EXISTS password_hash TEXT;",),
    ),
    Migration(
        version="0003",
        name="add_project_imports",
        statements=_PROJECT_IMPORTS_STATEMENTS,
    ),
    Migration(
        version="0004",
        name="add_policy_versions",
        statements=_POLICY_VERSIONS_STATEMENTS,
    ),
)


class MigrationError(RuntimeError):
    """Raised when migration registry validation or execution fails."""


def validate_migrations(migrations: Sequence[Migration]) -> tuple[Migration, ...]:
    """Validate migration versions are unique and strictly ordered."""
    seen: set[str] = set()
    ordered = tuple(sorted(migrations, key=lambda m: m.version))
    for mig in migrations:
        if not mig.version.strip():
            raise MigrationError("Migration version must be non-empty.")
        if mig.version in seen:
            raise MigrationError(f"Duplicate migration version: {mig.version}")
        seen.add(mig.version)
    if tuple(migrations) != ordered:
        raise MigrationError("Migrations must be registered in ascending version order.")
    return tuple(migrations)


def build_audit_role_privilege_sql(runtime_role: str) -> tuple[str, str]:
    """Return REVOKE/GRANT statements restricting runtime_role on audit_events."""
    if not _ROLE_IDENT_RE.fullmatch(runtime_role):
        raise MigrationError("Invalid PostgreSQL role identifier.")
    revoke_sql = f"REVOKE UPDATE, DELETE, TRUNCATE ON TABLE audit_events FROM {runtime_role};"
    grant_sql = f"GRANT SELECT, INSERT ON TABLE audit_events TO {runtime_role};"
    return revoke_sql, grant_sql


IMMUTABLE_TABLES: tuple[str, ...] = (
    "audit_events",
    "policy_versions",
    "evidence_snapshots",
    "decisions",
    "material_changes",
)

MUTABLE_TABLES: tuple[str, ...] = (
    "tenants",
    "users",
    "components",
    "component_versions",
    "assessments",
    "baselines",
    "jobs",
    "domain_events",
    "idempotency_keys",
    "projects",
    "project_imports",
    "dependency_edges",
)

ALL_APP_TABLES: tuple[str, ...] = IMMUTABLE_TABLES + MUTABLE_TABLES


def build_runtime_role_privilege_sql(runtime_role: str) -> list[str]:
    """Return idempotent least-privilege REVOKE/GRANT statements for runtime_role."""
    if not _ROLE_IDENT_RE.fullmatch(runtime_role):
        raise MigrationError("Invalid PostgreSQL role identifier.")

    statements: list[str] = []
    for table in (*ALL_APP_TABLES, "schema_migrations"):
        statements.append(f"REVOKE ALL ON TABLE {table} FROM {runtime_role};")
    for table in IMMUTABLE_TABLES:
        statements.append(f"GRANT SELECT, INSERT ON TABLE {table} TO {runtime_role};")
    for table in MUTABLE_TABLES:
        statements.append(f"GRANT SELECT, INSERT, UPDATE ON TABLE {table} TO {runtime_role};")
    return statements


def _apply_privileges_on_connection(
    conn: Connection,
    *,
    statements: list[str],
    expected: set[str],
) -> None:
    rows = conn.execute(
        text("SELECT tablename FROM pg_tables WHERE schemaname = 'public'")
    ).fetchall()
    existing = {row[0] for row in rows}
    missing = sorted(expected - existing)
    if missing:
        raise MigrationError(f"Missing expected tables for privilege grant: {missing}")
    for stmt in statements:
        conn.execute(text(stmt))


def apply_runtime_role_privileges(
    target: Engine | Connection,
    runtime_role: str = "trustgate_app",
) -> None:
    """Atomically apply least-privilege grants for runtime_role using migrator connection."""
    statements = build_runtime_role_privilege_sql(runtime_role)
    expected = set(ALL_APP_TABLES) | {"schema_migrations"}
    if isinstance(target, Connection):
        tx_ctx = target.begin_nested() if target.in_transaction() else target.begin()
        with tx_ctx:
            _apply_privileges_on_connection(target, statements=statements, expected=expected)
        return
    with target.begin() as conn:
        _apply_privileges_on_connection(conn, statements=statements, expected=expected)


def run_migrations(
    engine: Engine,
    migrations: Sequence[Migration] = MIGRATIONS,
    *,
    runtime_role: str | None = "trustgate_app",
) -> list[str]:
    """Apply pending migrations under a PostgreSQL session-level advisory lock."""
    validated = validate_migrations(migrations)
    applied_now: list[str] = []

    with engine.connect() as conn:
        conn.execute(
            text("SELECT pg_advisory_lock(:lock_key)"),
            {"lock_key": MIGRATION_ADVISORY_LOCK_KEY},
        )
        conn.commit()
        try:
            with conn.begin():
                conn.execute(text(_SCHEMA_MIGRATIONS_DDL))
                rows = conn.execute(text("SELECT version FROM schema_migrations")).fetchall()
                already_applied = {row[0] for row in rows}

            for mig in validated:
                if mig.version in already_applied:
                    continue
                with conn.begin():
                    for stmt in mig.statements:
                        conn.execute(text(stmt))
                    conn.execute(
                        text(
                            "INSERT INTO schema_migrations (version, name) VALUES (:version, :name)"
                        ),
                        {"version": mig.version, "name": mig.name},
                    )
                applied_now.append(mig.version)
            if runtime_role is not None:
                apply_runtime_role_privileges(conn, runtime_role=runtime_role)
        finally:
            try:
                conn.rollback()
            except Exception:
                pass
            conn.execute(
                text("SELECT pg_advisory_unlock(:lock_key)"),
                {"lock_key": MIGRATION_ADVISORY_LOCK_KEY},
            )
            conn.commit()

    return applied_now
