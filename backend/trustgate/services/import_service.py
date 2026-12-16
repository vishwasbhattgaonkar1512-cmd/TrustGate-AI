"""Automated project ZIP import service and durable background processor."""

import io
import re
import uuid
import zipfile
from collections.abc import Callable
from contextlib import AbstractContextManager
from typing import Any, BinaryIO

from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from trustgate.core.canonical import canonicalise_bytes
from trustgate.core.config import get_settings
from trustgate.core.fingerprint import hash_canonical_bytes
from trustgate.core.identity import ComponentType, build_component_identity
from trustgate.ingestion.archive_validator import ArchiveValidationError, validate_zip_bytes
from trustgate.ingestion.parsers import discover_project_files
from trustgate.ingestion.storage import (
    ArchiveStagingError,
    cleanup_staged_archive,
    load_staged_archive,
    stage_archive_stream,
)
from trustgate.persistence.repositories import (
    ComponentRepository,
    ComponentVersionRepository,
    DomainEventRepository,
    JobRepository,
    ProjectRepository,
)

_SLUG_RE = re.compile(r"[^a-z0-9]+")


def _slugify(name: str) -> str:
    slug = _SLUG_RE.sub("-", name.strip().lower()).strip("-")
    return slug or f"project-{uuid.uuid4().hex[:8]}"


def create_project_import(
    *,
    session: Session,
    tenant_id: uuid.UUID,
    actor_id: uuid.UUID,
    project_name: str,
    file_obj: BinaryIO,
    project_id: uuid.UUID | None = None,
    staging_dir: str | None = None,
) -> dict[str, Any]:
    """Stage ZIP upload, create project/import records, and queue durable background job."""
    clean_name = project_name.strip()
    if not clean_name:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="project_name must not be blank.",
        )

    proj_repo = ProjectRepository(session)
    if project_id is not None:
        proj = proj_repo.get_project(tenant_id=tenant_id, project_id=project_id)
        if proj is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Project not found.")
    else:
        from sqlalchemy.exc import IntegrityError

        from trustgate.persistence.repositories.tenants import RepositoryError

        try:
            proj = proj_repo.create_project(
                tenant_id=tenant_id, name=clean_name, slug=_slugify(clean_name)
            )
        except (RepositoryError, IntegrityError) as exc:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=(
                    f"Project '{clean_name}' already exists for this tenant. "
                    "Pass project_id to import a new snapshot into the existing project."
                ),
            ) from exc

    import_id = uuid.uuid4()
    try:
        _, archive_sha256 = stage_archive_stream(
            file_obj,
            tenant_id=tenant_id,
            import_id=import_id,
            staging_dir=staging_dir,
        )
    except ArchiveStagingError as exc:
        code = (
            status.HTTP_413_CONTENT_TOO_LARGE
            if exc.code == "ARCHIVE_TOO_LARGE"
            else status.HTTP_400_BAD_REQUEST
        )
        raise HTTPException(status_code=code, detail=exc.detail) from exc

    try:
        imp = proj_repo.create_import(
            tenant_id=tenant_id,
            project_id=proj.id,
            archive_sha256=archive_sha256,
            created_by=actor_id,
        )
        # Align staged file name with persisted import_id
        if imp.id != import_id:
            staged_bytes = load_staged_archive(
                tenant_id=tenant_id, import_id=import_id, staging_dir=staging_dir
            )
            cleanup_staged_archive(
                tenant_id=tenant_id, import_id=import_id, staging_dir=staging_dir
            )
            stage_archive_stream(
                io.BytesIO(staged_bytes),
                tenant_id=tenant_id,
                import_id=imp.id,
                staging_dir=staging_dir,
            )

        JobRepository(session).enqueue_job(
            tenant_id=tenant_id,
            job_type="run_project_import",
            dedup_key=f"import:{imp.id}",
            payload={
                "tenant_id": str(tenant_id),
                "import_id": str(imp.id),
                "project_id": str(proj.id),
                "actor_id": str(actor_id),
            },
        )
        DomainEventRepository(session).enqueue_event(
            tenant_id=tenant_id,
            event_type="project_import.requested",
            aggregate_type="project_import",
            aggregate_id=imp.id,
            payload={"project_id": str(proj.id), "import_id": str(imp.id)},
        )
    except Exception:
        cleanup_staged_archive(tenant_id=tenant_id, import_id=import_id, staging_dir=staging_dir)
        raise

    return {
        "import_id": str(imp.id),
        "project_id": str(proj.id),
        "processing_state": "QUEUED",
        "result_status": None,
        "status_url": f"/api/projects/imports/{imp.id}",
    }


def run_project_import_job(
    *,
    tenant_id: uuid.UUID,
    import_id: uuid.UUID,
    session_factory: Callable[[], AbstractContextManager[Session]],
    staging_dir: str | None = None,
) -> None:
    """Execute static ZIP validation, parsing, and inventory persistence."""
    with session_factory() as session:
        imp = ProjectRepository(session).get_import(tenant_id=tenant_id, import_id=import_id)
        if imp is None:
            raise ValueError("Project import not found.")
        if imp.processing_state == "COMPLETED":
            return
        ProjectRepository(session).update_import_state(
            tenant_id=tenant_id,
            import_id=import_id,
            processing_state="RUNNING",
            result_status=None,
        )

    effective_staging = staging_dir or (get_settings().import_staging_dir or None)
    try:
        raw_zip = load_staged_archive(
            tenant_id=tenant_id, import_id=import_id, staging_dir=effective_staging
        )
        validated = validate_zip_bytes(raw_zip)
        file_blobs: list[tuple[str, bytes]] = []
        with zipfile.ZipFile(io.BytesIO(raw_zip), mode="r") as zf:
            for entry in validated.entries:
                file_blobs.append((entry.path, zf.read(entry.path)))

        discovery = discover_project_files(file_blobs)
        warnings_list: list[dict[str, str]] = [
            {"code": "PARSER_WARNING", "message": w} for w in discovery.warnings
        ]
        result_status = discovery.status
        if len(discovery.components) == 0 and not discovery.failed_files:
            result_status = "PARTIAL"
            warnings_list.append(
                {
                    "code": "NO_PARSEABLE_MANIFESTS",
                    "message": "No parseable supported manifests found in archive.",
                }
            )

        with session_factory() as session:
            comp_repo = ComponentRepository(session)
            ver_repo = ComponentVersionRepository(session)
            proj_repo = ProjectRepository(session)

            from trustgate.persistence.repositories.assessments import AssessmentRepository
            from trustgate.persistence.repositories.jobs import JobRepository

            assess_repo = AssessmentRepository(session)
            job_repo = JobRepository(session)
            comp_map: dict[str, tuple[uuid.UUID, uuid.UUID]] = {}
            persisted_components: list[dict[str, Any]] = []
            for cand in discovery.components:
                ctype = cand.component_type or ComponentType.NPM_PACKAGE
                ident = build_component_identity(
                    tenant_id=str(tenant_id),
                    component_type=ctype,
                    source=cand.canonical_source or cand.name,
                )
                comp, _ = comp_repo.get_or_create_component(
                    tenant_id=tenant_id,
                    component_key=ident.logical_key,
                    component_type=ctype.value,
                    display_source=cand.display_identity,
                )
                snap = {"name": cand.name, "source_file": cand.source_file}
                fp = hash_canonical_bytes(canonicalise_bytes(snap)).digest
                ver, _ = ver_repo.create_version(
                    tenant_id=tenant_id,
                    component_id=comp.id,
                    fingerprint=fp,
                    canonical_version="1.0.0",
                    snapshot=snap,
                    submitted_version=cand.resolved_version,
                )
                comp_map[cand.name] = (comp.id, ver.id)
                for alias in (
                    getattr(cand, "external_ref", None),
                    getattr(cand, "bom_ref", None),
                    getattr(cand, "spdx_id", None),
                ):
                    if alias:
                        comp_map[alias] = (comp.id, ver.id)
                eligibility = classify_assessment_eligibility(
                    name=cand.name,
                    component_type=ctype.value,
                    declared_version=cand.declared_version,
                    resolved_version=cand.resolved_version,
                    has_mcp_evidence=bool(
                        snap.get("capabilities")
                        or snap.get("tools")
                        or snap.get("command")
                        or snap.get("url")
                    ),
                )
                assessment_id_str: str | None = None
                assessment_status: str | None = None
                if eligibility == "ELIGIBLE":
                    assess = assess_repo.create_assessment(
                        tenant_id=tenant_id,
                        component_id=comp.id,
                        component_version_id=ver.id,
                        status="PENDING",
                        stage="QUEUED",
                    )
                    job_repo.enqueue_job(
                        tenant_id=tenant_id,
                        job_type="run_assessment",
                        dedup_key=f"import:{import_id}:ver:{ver.id}",
                        payload={
                            "tenant_id": str(tenant_id),
                            "assessment_id": str(assess.id),
                            "component_id": str(comp.id),
                            "component_version_id": str(ver.id),
                            "component_type": ctype.value,
                            "source": cand.name,
                            "submitted_version": ver.submitted_version,
                        },
                    )
                    assessment_id_str = str(assess.id)
                    assessment_status = assess.status
                persisted_components.append(
                    {
                        "component_id": str(comp.id),
                        "component_version_id": str(ver.id),
                        "name": cand.name,
                        "component_type": ctype.value,
                        "declared_version": cand.declared_version,
                        "resolved_version": cand.resolved_version,
                        "assessment_eligibility": eligibility,
                        "assessment_id": assessment_id_str,
                        "assessment_status": assessment_status,
                        "source_file": cand.source_file,
                    }
                )

            unresolved_rel_warnings: list[str] = []
            for rel in discovery.relationships:
                src = comp_map.get(rel.parent_identity)
                tgt = comp_map.get(rel.child_identity)
                if src and tgt:
                    proj_repo.add_dependency_edge(
                        tenant_id=tenant_id,
                        project_import_id=import_id,
                        source_component_id=src[0],
                        target_component_id=tgt[0],
                        source_version_id=src[1],
                        target_version_id=tgt[1],
                        relationship_type=rel.relationship_type,
                        scope=rel.scope,
                        source_file=rel.source_file,
                    )
                else:
                    unresolved_rel_warnings.append(
                        f"UNRESOLVED_RELATIONSHIP: {rel.parent_identity} -> "
                        f"{rel.child_identity} ({rel.source_file})"
                    )

            inventory_payload = [
                {
                    "detected_ecosystems": list(discovery.detected_ecosystems),
                    "detected_files": [
                        f.model_dump(mode="json") for f in discovery.supported_files
                    ],
                    "unsupported_files": [
                        f.model_dump(mode="json") for f in discovery.unsupported_files
                    ],
                    "components": persisted_components,
                }
            ]
            proj_repo.update_import_state(
                tenant_id=tenant_id,
                import_id=import_id,
                processing_state="COMPLETED",
                result_status=result_status,
                file_inventory=inventory_payload,
                warnings=[
                    *warnings_list,
                    *[
                        {"code": "UNRESOLVED_RELATIONSHIP", "message": w}
                        for w in unresolved_rel_warnings
                    ],
                ],
            )
            DomainEventRepository(session).enqueue_event(
                tenant_id=tenant_id,
                event_type="project_import.completed",
                aggregate_type="project_import",
                aggregate_id=import_id,
                payload={"import_id": str(import_id), "result_status": result_status},
            )
        cleanup_staged_archive(
            tenant_id=tenant_id, import_id=import_id, staging_dir=effective_staging
        )
    except ArchiveValidationError as exc:
        with session_factory() as session:
            ProjectRepository(session).update_import_state(
                tenant_id=tenant_id,
                import_id=import_id,
                processing_state="FAILED",
                result_status="FAILED",
                failure_reason=f"{type(exc).__name__}: {exc}",
            )
        cleanup_staged_archive(
            tenant_id=tenant_id, import_id=import_id, staging_dir=effective_staging
        )
        return
    except (ArchiveStagingError, Exception) as exc:
        with session_factory() as session:
            ProjectRepository(session).update_import_state(
                tenant_id=tenant_id,
                import_id=import_id,
                processing_state="FAILED",
                result_status="FAILED",
                failure_reason=f"{type(exc).__name__}: {exc}",
            )
        raise


def classify_assessment_eligibility(
    *,
    name: str | None,
    component_type: str,
    declared_version: str | None,
    resolved_version: str | None,
    has_mcp_evidence: bool = False,
) -> str:
    """Classify whether an imported component is eligible for package assessment."""
    if not name or not name.strip():
        return "INELIGIBLE"
    if component_type not in {"NPM_PACKAGE", "PYPI_PACKAGE", "MCP_SERVER"}:
        return "UNSUPPORTED"
    if component_type == "MCP_SERVER":
        return "ELIGIBLE" if has_mcp_evidence else "NEEDS_RESOLUTION"
    if not resolved_version:
        return "NEEDS_RESOLUTION"
    return "ELIGIBLE"


def _sanitize_failure_reason(raw: str | None) -> tuple[str | None, str | None]:
    if not raw:
        return None, None
    prefix, _, msg = raw.partition(":")
    code_map = {
        "ArchiveValidationError": "ARCHIVE_VALIDATION_ERROR",
        "ArchiveStagingError": "ARCHIVE_STAGING_ERROR",
    }
    code = code_map.get(prefix.strip(), "IMPORT_FAILED")
    clean = (msg or raw).strip()
    if ":\\" in clean or clean.startswith("/"):
        clean = "Archive processing failed due to a storage or validation error."
    return code, clean[:200]


def get_project_import_status(
    *,
    session: Session,
    tenant_id: uuid.UUID,
    import_id: uuid.UUID,
) -> dict[str, Any]:
    """Retrieve persisted project import state and inventory."""
    repo = ProjectRepository(session)
    imp = repo.get_import(tenant_id=tenant_id, import_id=import_id)
    if imp is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Import not found.")
    proj = repo.get_project(tenant_id=tenant_id, project_id=imp.project_id)
    edges = repo.list_dependency_edges(tenant_id=tenant_id, project_import_id=imp.id)
    inv = imp.file_inventory[0] if imp.file_inventory else {}
    failure_code, failure_message = _sanitize_failure_reason(getattr(imp, "failure_reason", None))

    return {
        "import_id": str(imp.id),
        "project_id": str(imp.project_id),
        "processing_state": imp.processing_state,
        "result_status": imp.result_status,
        "failure_code": failure_code,
        "failure_message": failure_message,
        "project": {
            "id": str(proj.id) if proj else str(imp.project_id),
            "name": proj.name if proj else "",
            "detected_ecosystems": inv.get("detected_ecosystems", []),
        },
        "components": inv.get("components", []),
        "dependency_edges": [
            {
                "id": str(e.id),
                "source_component_id": str(e.source_component_id),
                "target_component_id": str(e.target_component_id),
                "source_version_id": str(e.source_version_id) if e.source_version_id else None,
                "target_version_id": str(e.target_version_id) if e.target_version_id else None,
                "relationship_type": e.relationship_type,
                "scope": e.scope,
                "source_file": e.source_file,
            }
            for e in edges
        ],
        "detected_files": inv.get("detected_files", []),
        "unsupported_files": inv.get("unsupported_files", []),
        "warnings": imp.warnings,
    }
