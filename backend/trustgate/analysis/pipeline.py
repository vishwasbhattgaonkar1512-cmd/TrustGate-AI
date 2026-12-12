"""Seven-stage deterministic assessment pipeline for TrustGate AI.

Stages:
    1. INPUT_VALIDATION
    2. COMPONENT_IDENTITY_AND_FINGERPRINT
    3. MCP_OR_PACKAGE_ANALYSIS
    4. SEMANTIC_DIFF
    5. EVIDENCE_COLLECTION (executed outside any open DB transaction)
    6. POLICY_EVALUATION
    7. FINALIZE_ASSESSMENT

Transaction Boundary:
    Reads context in a short session, releases DB resources before external
    HTTP adapter calls, and persists evidence, decision, material changes,
    audit event, outbox event, and final assessment status in a short write
    session. Never advances baselines.
"""

import uuid
from collections.abc import Callable
from contextlib import AbstractContextManager
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict
from sqlalchemy import select
from sqlalchemy.orm import Session

from trustgate.adapters.npm import NpmAdapter
from trustgate.adapters.osv import OSVAdapter
from trustgate.adapters.pypi import PyPIAdapter
from trustgate.core.canonical import canonicalise_bytes
from trustgate.core.fingerprint import hash_canonical_bytes
from trustgate.core.identity import ComponentType, build_component_identity
from trustgate.core.models import EvidenceBlock
from trustgate.core.policy import PolicyDecision, evaluate_policy
from trustgate.mcp_security.config_parser import parse_mcp_config
from trustgate.mcp_security.manifest_parser import parse_mcp_manifest
from trustgate.mcp_security.permission_deriver import (
    PermissionDerivationResult,
    PermissionScope,
    derive_mcp_permissions,
)
from trustgate.mcp_security.semantic_diff import SemanticDiffResult, compute_semantic_diff
from trustgate.persistence.models_db import ComponentVersionModel
from trustgate.persistence.repositories import (
    AssessmentRepository,
    AuditEventRepository,
    BaselineRepository,
    DecisionRepository,
    DomainEventRepository,
    EvidenceRepository,
    MaterialChangeRepository,
)
from trustgate.security.redaction import redact_secrets


class PipelineStage(StrEnum):
    """Ordered stages of the TrustGate assessment lifecycle."""

    INPUT_VALIDATION = "INPUT_VALIDATION"
    COMPONENT_IDENTITY_AND_FINGERPRINT = "COMPONENT_IDENTITY_AND_FINGERPRINT"
    MCP_OR_PACKAGE_ANALYSIS = "MCP_OR_PACKAGE_ANALYSIS"
    SEMANTIC_DIFF = "SEMANTIC_DIFF"
    EVIDENCE_COLLECTION = "EVIDENCE_COLLECTION"
    POLICY_EVALUATION = "POLICY_EVALUATION"
    FINALIZE_ASSESSMENT = "FINALIZE_ASSESSMENT"


class AssessmentPipelineError(ValueError):
    """Raised when assessment input or persisted context is invalid."""


class AssessmentPipelineInput(BaseModel):
    """Validated input contract for running an assessment."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    tenant_id: uuid.UUID
    assessment_id: uuid.UUID
    component_id: uuid.UUID
    component_version_id: uuid.UUID
    component_type: ComponentType
    source: str
    submitted_version: str | None = None
    registry_source: str | None = None
    mcp_config: dict[str, Any] | None = None
    mcp_manifest: dict[str, Any] | None = None
    declared_scopes: tuple[PermissionScope, ...] = ()
    actor_id: uuid.UUID | None = None


class AssessmentPipelineResult(BaseModel):
    """Structured, deterministic output of the seven-stage pipeline."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    assessment_id: uuid.UUID
    component_id: uuid.UUID
    component_version_id: uuid.UUID
    logical_key: str
    fingerprint: str
    completed_stages: tuple[PipelineStage, ...]
    evidence_ids: tuple[str, ...]
    semantic_diff: SemanticDiffResult | None = None
    decision: PolicyDecision
    final_status: str
    decision_id: str


def run_assessment(
    *,
    input_data: AssessmentPipelineInput,
    session_factory: Callable[[], AbstractContextManager[Session]],
    osv_adapter: OSVAdapter | None = None,
    npm_adapter: NpmAdapter | None = None,
    pypi_adapter: PyPIAdapter | None = None,
) -> AssessmentPipelineResult:
    """Execute the seven-stage assessment pipeline with separated DB/HTTP boundaries."""
    completed: list[PipelineStage] = []

    # Stage 1: INPUT_VALIDATION
    if not input_data.source.strip():
        raise AssessmentPipelineError("Component source must be non-empty.")
    if input_data.component_type in {ComponentType.PYPI_PACKAGE, ComponentType.NPM_PACKAGE}:
        if not input_data.submitted_version or not input_data.submitted_version.strip():
            raise AssessmentPipelineError("Package assessments require submitted_version.")
    completed.append(PipelineStage.INPUT_VALIDATION)

    # Stage 2: COMPONENT_IDENTITY_AND_FINGERPRINT
    identity = build_component_identity(
        tenant_id=str(input_data.tenant_id),
        component_type=input_data.component_type,
        source=input_data.source,
        registry_source=input_data.registry_source,
    )
    semantic_payload = redact_secrets(
        {
            "component_type": input_data.component_type.value,
            "source": identity.normalized_source,
            "submitted_version": input_data.submitted_version,
            "mcp_config": input_data.mcp_config,
            "mcp_manifest": input_data.mcp_manifest,
        }
    )
    fingerprint = hash_canonical_bytes(canonicalise_bytes(semantic_payload)).digest
    completed.append(PipelineStage.COMPONENT_IDENTITY_AND_FINGERPRINT)

    # Stage 3: MCP_OR_PACKAGE_ANALYSIS
    parsed_cfg = None
    parsed_manifest = None
    perm_result: PermissionDerivationResult | None = None
    if input_data.component_type == ComponentType.MCP_SERVER:
        if input_data.mcp_config is not None:
            cfg_res = parse_mcp_config(input_data.mcp_config, tenant_id=str(input_data.tenant_id))
            if cfg_res.servers:
                parsed_cfg = cfg_res.servers[0]
        if input_data.mcp_manifest is not None:
            parsed_manifest = parse_mcp_manifest(input_data.mcp_manifest)
        perm_result = derive_mcp_permissions(
            manifest=parsed_manifest,
            declared_scopes=input_data.declared_scopes,
        )
    completed.append(PipelineStage.MCP_OR_PACKAGE_ANALYSIS)

    # Read persisted assessment + active baseline in a short DB session, then release
    prev_snapshot: dict[str, Any] | None = None
    with session_factory() as session:
        assess_repo = AssessmentRepository(session)
        existing = assess_repo.get_assessment(
            tenant_id=input_data.tenant_id,
            assessment_id=input_data.assessment_id,
        )
        if existing is None:
            raise AssessmentPipelineError("Assessment not found for tenant.")
        active_baseline = BaselineRepository(session).get_active_baseline(
            tenant_id=input_data.tenant_id,
            component_id=input_data.component_id,
        )
        if active_baseline is not None:
            base_ver = session.execute(
                select(ComponentVersionModel).where(
                    ComponentVersionModel.tenant_id == input_data.tenant_id,
                    ComponentVersionModel.id == active_baseline.component_version_id,
                )
            ).scalar_one_or_none()
            if base_ver is not None and isinstance(base_ver.snapshot, dict):
                prev_snapshot = base_ver.snapshot

    # Stage 4: SEMANTIC_DIFF
    semantic_diff: SemanticDiffResult | None = None
    if input_data.component_type == ComponentType.MCP_SERVER:
        prev_cfg = None
        prev_manifest = None
        prev_perms = None
        if prev_snapshot is not None:
            raw_prev_cfg = prev_snapshot.get("mcp_config")
            if isinstance(raw_prev_cfg, dict):
                cfg_res = parse_mcp_config(raw_prev_cfg, tenant_id=str(input_data.tenant_id))
                if cfg_res.servers:
                    prev_cfg = cfg_res.servers[0]
            raw_prev_manifest = prev_snapshot.get("mcp_manifest")
            if isinstance(raw_prev_manifest, dict):
                prev_manifest = parse_mcp_manifest(raw_prev_manifest)
                prev_perms = derive_mcp_permissions(manifest=prev_manifest)
        semantic_diff = compute_semantic_diff(
            prev_config=prev_cfg,
            curr_config=parsed_cfg,
            prev_manifest=prev_manifest,
            curr_manifest=parsed_manifest,
            prev_permissions=prev_perms,
            curr_permissions=perm_result,
        )
    completed.append(PipelineStage.SEMANTIC_DIFF)

    # Stage 5: EVIDENCE_COLLECTION (outside any DB transaction)
    evidence_blocks: list[EvidenceBlock] = []
    if input_data.component_type in {ComponentType.PYPI_PACKAGE, ComponentType.NPM_PACKAGE}:
        ver = input_data.submitted_version or ""
        osv = osv_adapter or OSVAdapter()
        evidence_blocks.append(
            osv.fetch(
                component_type=input_data.component_type,
                package_name=identity.normalized_source,
                version=ver,
            )
        )
        if input_data.component_type == ComponentType.PYPI_PACKAGE:
            pypi = pypi_adapter or PyPIAdapter()
            evidence_blocks.append(
                pypi.fetch(package_name=identity.normalized_source, version=ver)
            )
        else:
            npm = npm_adapter or NpmAdapter()
            evidence_blocks.append(
                npm.fetch(package_name=identity.normalized_source, version=ver)
            )
    elif input_data.component_type == ComponentType.GIT_REPO:
        osv = osv_adapter or OSVAdapter()
        evidence_blocks.append(
            osv.fetch(
                component_type=input_data.component_type,
                package_name=identity.normalized_source,
                version=input_data.submitted_version or "HEAD",
            )
        )
    completed.append(PipelineStage.EVIDENCE_COLLECTION)

    # Stage 6: POLICY_EVALUATION
    decision = evaluate_policy(
        component_type=input_data.component_type,
        evidence_blocks=evidence_blocks,
        permission_result=perm_result,
    )
    completed.append(PipelineStage.POLICY_EVALUATION)

    # Stage 7: FINALIZE_ASSESSMENT (atomic caller-owned write session)
    evidence_ids: list[str] = []
    with session_factory() as session:
        ev_repo = EvidenceRepository(session)
        for block in evidence_blocks:
            ev_row = ev_repo.create_evidence(
                tenant_id=input_data.tenant_id,
                assessment_id=input_data.assessment_id,
                kind=block.kind,
                source=block.source,
                provenance=block.provenance.value,
                status=block.status.value,
                data=block.data,
                payload_hash=block.hash or ("0" * 64),
                reason=block.reason,
            )
            evidence_ids.append(str(ev_row.id))

        if semantic_diff is not None and semantic_diff.has_changes:
            MaterialChangeRepository(session).create_material_change(
                tenant_id=input_data.tenant_id,
                component_id=input_data.component_id,
                assessment_id=input_data.assessment_id,
                materiality=semantic_diff.overall_materiality.value,
                reassessment_scope=semantic_diff.reassessment_scope.value,
                changes=[c.model_dump() for c in semantic_diff.changes],
            )

        dec_row = DecisionRepository(session).create_decision(
            tenant_id=input_data.tenant_id,
            component_id=input_data.component_id,
            assessment_id=input_data.assessment_id,
            verdict=decision.verdict.value,
            rule_id=",".join(decision.rule_ids) if decision.rule_ids else "POLICY_ALLOW",
            reason=decision.explanation,
            evidence_refs=list(decision.evidence_refs),
        )
        decision_id = str(dec_row.id)

        AssessmentRepository(session).update_status(
            tenant_id=input_data.tenant_id,
            assessment_id=input_data.assessment_id,
            status="COMPLETED",
            stage="DONE",
        )

        AuditEventRepository(session).append_event(
            tenant_id=input_data.tenant_id,
            event_type="assessment.completed",
            actor_id=input_data.actor_id,
            payload={
                "assessment_id": str(input_data.assessment_id),
                "verdict": decision.verdict.value,
                "decision_id": decision_id,
            },
        )
        DomainEventRepository(session).enqueue_event(
            tenant_id=input_data.tenant_id,
            event_type="assessment.completed",
            aggregate_type="assessment",
            aggregate_id=input_data.assessment_id,
            payload={"verdict": decision.verdict.value, "decision_id": decision_id},
        )

    completed.append(PipelineStage.FINALIZE_ASSESSMENT)

    return AssessmentPipelineResult(
        assessment_id=input_data.assessment_id,
        component_id=input_data.component_id,
        component_version_id=input_data.component_version_id,
        logical_key=identity.logical_key,
        fingerprint=fingerprint,
        completed_stages=tuple(completed),
        evidence_ids=tuple(evidence_ids),
        semantic_diff=semantic_diff,
        decision=decision,
        final_status="COMPLETED",
        decision_id=decision_id,
    )
