"""Component registration, static detection, reassessment, and assessment services."""

import uuid
from typing import Any

from fastapi import HTTPException, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session

from trustgate.core.canonical import canonicalise_bytes
from trustgate.core.fingerprint import hash_canonical_bytes
from trustgate.core.identity import ComponentType, build_component_identity, normalize_source
from trustgate.mcp_security.config_parser import parse_mcp_config
from trustgate.mcp_security.manifest_parser import parse_mcp_manifest
from trustgate.persistence.repositories import (
    AssessmentRepository,
    AuditEventRepository,
    ComponentRepository,
    ComponentVersionRepository,
    DecisionRepository,
    DomainEventRepository,
    EvidenceRepository,
    IdempotencyRepository,
    JobRepository,
    MaterialChangeRepository,
)
from trustgate.security.redaction import redact_secrets


class DetectComponentRequest(BaseModel):
    """Static component detection request."""

    model_config = ConfigDict(extra="forbid")

    component_type: ComponentType
    source: str = Field(..., min_length=1)
    mcp_config: dict[str, Any] | None = None
    mcp_manifest: dict[str, Any] | None = None


class DetectComponentResponse(BaseModel):
    """Static component detection result."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    component_type: ComponentType
    normalized_source: str
    display_source: str
    mcp_server_count: int = 0
    mcp_tool_count: int = 0


class RegisterComponentRequest(BaseModel):
    """Component registration request (server computes identity & fingerprint)."""

    model_config = ConfigDict(extra="forbid")

    component_type: ComponentType
    source: str = Field(..., min_length=1)
    submitted_version: str | None = None
    registry_source: str | None = None
    mcp_config: dict[str, Any] | None = None
    mcp_manifest: dict[str, Any] | None = None


class RegisterComponentResponse(BaseModel):
    """Queued assessment registration response (HTTP 202)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    component_id: uuid.UUID
    component_version_id: uuid.UUID
    assessment_id: uuid.UUID
    logical_key: str
    fingerprint: str
    status: str = "QUEUED"


def detect_component(
    *,
    tenant_id: uuid.UUID,
    req: DetectComponentRequest,
) -> DetectComponentResponse:
    """Statically detect and normalize component metadata without persistence or execution."""
    norm, disp = normalize_source(req.source, req.component_type)
    srv_count = 0
    tool_count = 0
    if req.component_type == ComponentType.MCP_SERVER:
        if req.mcp_config is not None:
            srv_count = len(parse_mcp_config(req.mcp_config, tenant_id=str(tenant_id)).servers)
        if req.mcp_manifest is not None:
            tool_count = len(parse_mcp_manifest(req.mcp_manifest).tools)
    return DetectComponentResponse(
        component_type=req.component_type,
        normalized_source=norm,
        display_source=disp,
        mcp_server_count=srv_count,
        mcp_tool_count=tool_count,
    )


def register_component(
    *,
    session: Session,
    tenant_id: uuid.UUID,
    actor_id: uuid.UUID,
    req: RegisterComponentRequest,
    idempotency_key: str | None = None,
) -> RegisterComponentResponse:
    """Atomically register component, version, assessment, outbox, job, and audit."""
    req_hash = hash_canonical_bytes(
        canonicalise_bytes(redact_secrets(req.model_dump(mode="json")))
    ).digest

    if idempotency_key:
        idem_repo = IdempotencyRepository(session)
        rec, created = idem_repo.reserve_key(
            tenant_id=tenant_id,
            key=idempotency_key,
            endpoint="/api/components",
            request_hash=req_hash,
        )
        if not created and rec.response_body is not None:
            return RegisterComponentResponse(**rec.response_body)

    identity = build_component_identity(
        tenant_id=str(tenant_id),
        component_type=req.component_type,
        source=req.source,
        registry_source=req.registry_source,
    )
    snapshot = redact_secrets(
        {
            "component_type": req.component_type.value,
            "source": identity.normalized_source,
            "submitted_version": req.submitted_version,
            "mcp_config": req.mcp_config,
            "mcp_manifest": req.mcp_manifest,
        }
    )
    fingerprint = hash_canonical_bytes(canonicalise_bytes(snapshot)).digest

    comp, _ = ComponentRepository(session).get_or_create_component(
        tenant_id=tenant_id,
        component_key=identity.logical_key,
        component_type=req.component_type.value,
        display_source=identity.display_source,
    )
    ver, _ = ComponentVersionRepository(session).create_version(
        tenant_id=tenant_id,
        component_id=comp.id,
        fingerprint=fingerprint,
        canonical_version="1.0.0",
        snapshot=snapshot,
        submitted_version=req.submitted_version,
    )
    assess = AssessmentRepository(session).create_assessment(
        tenant_id=tenant_id,
        component_id=comp.id,
        component_version_id=ver.id,
        status="PENDING",
        stage="QUEUED",
    )
    DomainEventRepository(session).enqueue_event(
        tenant_id=tenant_id,
        event_type="assessment.requested",
        aggregate_type="assessment",
        aggregate_id=assess.id,
        payload={"component_id": str(comp.id), "assessment_id": str(assess.id)},
    )
    JobRepository(session).enqueue_job(
        tenant_id=tenant_id,
        job_type="run_assessment",
        dedup_key=f"assess:{assess.id}",
        payload={
            "tenant_id": str(tenant_id),
            "assessment_id": str(assess.id),
            "component_id": str(comp.id),
            "component_version_id": str(ver.id),
            "component_type": req.component_type.value,
            "source": req.source,
            "submitted_version": req.submitted_version,
            "registry_source": req.registry_source,
            "mcp_config": req.mcp_config,
            "mcp_manifest": req.mcp_manifest,
            "actor_id": str(actor_id),
        },
    )
    AuditEventRepository(session).append_event(
        tenant_id=tenant_id,
        event_type="component.registered",
        actor_id=actor_id,
        payload={"component_id": str(comp.id), "assessment_id": str(assess.id)},
    )

    resp = RegisterComponentResponse(
        component_id=comp.id,
        component_version_id=ver.id,
        assessment_id=assess.id,
        logical_key=identity.logical_key,
        fingerprint=fingerprint,
        status="QUEUED",
    )
    if idempotency_key:
        IdempotencyRepository(session).store_response(
            tenant_id=tenant_id,
            key=idempotency_key,
            endpoint="/api/components",
            response_status=status.HTTP_202_ACCEPTED,
            response_body=resp.model_dump(mode="json"),
        )
    return resp


def list_components(*, session: Session, tenant_id: uuid.UUID) -> list[dict[str, Any]]:
    """List components belonging strictly to tenant_id."""
    rows = ComponentRepository(session).list_components(tenant_id=tenant_id)
    return [
        {
            "id": str(r.id),
            "component_key": r.component_key,
            "component_type": r.component_type,
            "display_source": r.display_source,
            "current_version_id": str(r.current_version_id) if r.current_version_id else None,
        }
        for r in rows
    ]


def list_component_changes(
    *, session: Session, tenant_id: uuid.UUID, component_id: uuid.UUID
) -> list[dict[str, Any]]:
    """List material changes for a tenant-owned component."""
    comp = ComponentRepository(session).get_component(
        tenant_id=tenant_id,
        component_id=component_id,
    )
    if comp is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Component not found.")
    rows = MaterialChangeRepository(session).list_for_component(
        tenant_id=tenant_id, component_id=component_id
    )
    return [
        {
            "id": str(r.id),
            "assessment_id": str(r.assessment_id),
            "materiality": r.materiality,
            "reassessment_scope": r.reassessment_scope,
            "changes": r.changes,
        }
        for r in rows
    ]


def reassess_component(
    *,
    session: Session,
    tenant_id: uuid.UUID,
    component_id: uuid.UUID,
    actor_id: uuid.UUID,
) -> dict[str, Any]:
    """Queue a reassessment for an existing tenant-owned component."""
    comp = ComponentRepository(session).get_component(
        tenant_id=tenant_id,
        component_id=component_id,
    )
    if comp is None or comp.current_version_id is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Component or current version not found.",
        )
    assess = AssessmentRepository(session).create_assessment(
        tenant_id=tenant_id,
        component_id=comp.id,
        component_version_id=comp.current_version_id,
        status="PENDING",
        stage="QUEUED",
    )
    DomainEventRepository(session).enqueue_event(
        tenant_id=tenant_id,
        event_type="assessment.requested",
        aggregate_type="assessment",
        aggregate_id=assess.id,
        payload={"component_id": str(comp.id), "assessment_id": str(assess.id)},
    )
    JobRepository(session).enqueue_job(
        tenant_id=tenant_id,
        job_type="run_assessment",
        dedup_key=f"assess:{assess.id}",
        payload={
            "tenant_id": str(tenant_id),
            "assessment_id": str(assess.id),
            "component_id": str(comp.id),
            "component_version_id": str(comp.current_version_id),
            "component_type": comp.component_type,
            "source": comp.display_source,
            "actor_id": str(actor_id),
        },
    )
    return {"assessment_id": str(assess.id), "status": "QUEUED"}


def get_assessment_detail(
    *, session: Session, tenant_id: uuid.UUID, assessment_id: uuid.UUID
) -> dict[str, Any]:
    """Retrieve a tenant-scoped assessment with its evidence and decisions."""
    assess = AssessmentRepository(session).get_assessment(
        tenant_id=tenant_id, assessment_id=assessment_id
    )
    if assess is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Assessment not found.")
    ev_rows = EvidenceRepository(session).list_for_assessment(
        tenant_id=tenant_id, assessment_id=assessment_id
    )
    dec_rows = DecisionRepository(session).list_for_assessment(
        tenant_id=tenant_id, assessment_id=assessment_id
    )
    return {
        "id": str(assess.id),
        "component_id": str(assess.component_id),
        "component_version_id": str(assess.component_version_id),
        "status": assess.status,
        "stage": assess.stage,
        "evidence": [
            {
                "id": str(e.id),
                "kind": e.kind,
                "status": e.status,
                "provenance": e.provenance,
                "reason": e.reason,
            }
            for e in ev_rows
        ],
        "decisions": [
            {
                "id": str(d.id),
                "verdict": d.verdict,
                "rule_id": d.rule_id,
                "reason": d.reason,
            }
            for d in dec_rows
        ],
    }
