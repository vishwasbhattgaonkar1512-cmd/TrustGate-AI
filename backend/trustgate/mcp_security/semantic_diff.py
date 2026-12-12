"""Deterministic, static-only MCP semantic diff and materiality engine.

Purpose:
    Compare two MCP contract snapshots (server declaration, tools manifest,
    and derived permissions), produce deterministic field-level differences,
    classify materiality independently from verification completeness, and
    determine selective reassessment scope.
"""

import re
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict

from trustgate.core.models import EvidenceStatus
from trustgate.mcp_security.models import (
    ManifestCompleteness,
    McpManifestParseResult,
    McpServerDeclaration,
    McpToolDefinition,
)
from trustgate.mcp_security.permission_deriver import (
    PermissionDerivationResult,
    PermissionScope,
)


class MaterialityLevel(StrEnum):
    """Materiality classification of semantic contract changes."""

    COSMETIC = "COSMETIC"
    LOW = "LOW"
    SIGNIFICANT = "SIGNIFICANT"
    CRITICAL = "CRITICAL"


class VerificationCompleteness(StrEnum):
    """Completeness of verification evidence for the compared contracts."""

    VERIFIED = "VERIFIED"
    PARTIAL = "PARTIAL"
    UNKNOWN = "UNKNOWN"
    FAILED = "FAILED"


class ReassessmentScope(StrEnum):
    """Selective reassessment scope required by detected changes."""

    NONE = "NONE"
    METADATA_ONLY = "METADATA_ONLY"
    PERMISSION_REASSESSMENT = "PERMISSION_REASSESSMENT"
    FULL_REASSESSMENT = "FULL_REASSESSMENT"


class FieldChange(BaseModel):
    """Deterministic field-level change record."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    path: str
    change_type: Literal["ADDED", "REMOVED", "MODIFIED"]
    materiality: MaterialityLevel
    rule_id: str
    reason: str
    tool_name: str | None = None
    before_value: Any = None
    after_value: Any = None


class SemanticDiffResult(BaseModel):
    """Immutable semantic comparison output without baseline mutation or verdicts."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    has_changes: bool
    overall_materiality: MaterialityLevel
    verification_completeness: VerificationCompleteness
    reassessment_scope: ReassessmentScope
    changed_tools: tuple[str, ...]
    affected_axes: tuple[str, ...]
    changes: tuple[FieldChange, ...]


_MATERIALITY_RANK = {
    MaterialityLevel.COSMETIC: 0,
    MaterialityLevel.LOW: 1,
    MaterialityLevel.SIGNIFICANT: 2,
    MaterialityLevel.CRITICAL: 3,
}

_SUSPICIOUS_DESC_RE = re.compile(
    r"(ignore\s+(all\s+)?previous\s+instructions|bypass|exfiltrate|override\s+policy|system\s+prompt)",
    re.IGNORECASE,
)

_HIGH_RISK_SCOPES = frozenset(
    {
        PermissionScope.EXEC_COMMAND,
        PermissionScope.NET_EGRESS,
        PermissionScope.FS_WRITE,
        PermissionScope.REPO_WRITE,
        PermissionScope.DB_WRITE,
        PermissionScope.SECRETS_READ,
    }
)


def _max_materiality(a: MaterialityLevel, b: MaterialityLevel) -> MaterialityLevel:
    return a if _MATERIALITY_RANK[a] >= _MATERIALITY_RANK[b] else b


def _combine_completeness(
    prev_manifest: McpManifestParseResult | None,
    curr_manifest: McpManifestParseResult | None,
    prev_perms: PermissionDerivationResult | None,
    curr_perms: PermissionDerivationResult | None,
) -> VerificationCompleteness:
    statuses: list[VerificationCompleteness] = []
    for m in (prev_manifest, curr_manifest):
        if m is None:
            statuses.append(VerificationCompleteness.UNKNOWN)
        elif m.completeness == ManifestCompleteness.PARTIAL:
            statuses.append(VerificationCompleteness.PARTIAL)
        else:
            statuses.append(VerificationCompleteness.VERIFIED)

    for p in (prev_perms, curr_perms):
        if p is None:
            continue
        if p.contract_coverage == EvidenceStatus.FAILED:
            statuses.append(VerificationCompleteness.FAILED)
        elif p.contract_coverage == EvidenceStatus.UNKNOWN:
            statuses.append(VerificationCompleteness.UNKNOWN)

    if VerificationCompleteness.FAILED in statuses:
        return VerificationCompleteness.FAILED
    if VerificationCompleteness.UNKNOWN in statuses:
        return VerificationCompleteness.UNKNOWN
    if VerificationCompleteness.PARTIAL in statuses:
        return VerificationCompleteness.PARTIAL
    return VerificationCompleteness.VERIFIED


def _diff_server_configs(
    prev: McpServerDeclaration,
    curr: McpServerDeclaration,
    changes: list[FieldChange],
    axes: set[str],
) -> None:
    critical_fields = (
        ("config.transport", prev.transport.value, curr.transport.value, "DIFF-CFG-TRANSPORT"),
        ("config.command", prev.command, curr.command, "DIFF-CFG-COMMAND"),
        ("config.args", list(prev.args), list(curr.args), "DIFF-CFG-ARGS"),
        ("config.url", prev.url, curr.url, "DIFF-CFG-URL"),
        ("config.headers", prev.headers, curr.headers, "DIFF-CFG-HEADERS"),
    )
    for path, before, after, rule_id in critical_fields:
        if before != after:
            axes.add("server_identity_and_transport")
            changes.append(
                FieldChange(
                    path=path,
                    change_type="MODIFIED",
                    materiality=MaterialityLevel.CRITICAL,
                    rule_id=rule_id,
                    reason=f"Launch/endpoint field '{path}' changed.",
                    before_value=before,
                    after_value=after,
                )
            )

    if prev.env_keys != curr.env_keys:
        axes.add("server_environment")
        changes.append(
            FieldChange(
                path="config.env_keys",
                change_type="MODIFIED",
                materiality=MaterialityLevel.SIGNIFICANT,
                rule_id="DIFF-CFG-ENV-KEYS",
                reason="Declared environment variable keys changed.",
                before_value=list(prev.env_keys),
                after_value=list(curr.env_keys),
            )
        )


def _is_dangerous_annotation_flip(before: dict[str, Any], after: dict[str, Any]) -> bool:
    if before.get("readOnlyHint") is True and after.get("readOnlyHint") is False:
        return True
    if before.get("destructiveHint") is False and after.get("destructiveHint") is True:
        return True
    if before.get("openWorldHint") is False and after.get("openWorldHint") is True:
        return True
    return False


def _diff_tool(
    prev: McpToolDefinition,
    curr: McpToolDefinition,
    changes: list[FieldChange],
    changed_tools: set[str],
    axes: set[str],
) -> None:
    if prev.icons != curr.icons:
        changed_tools.add(curr.name)
        changes.append(
            FieldChange(
                path=f"tools.{curr.name}.icons",
                change_type="MODIFIED",
                materiality=MaterialityLevel.COSMETIC,
                rule_id="DIFF-TOOL-ICONS",
                reason="Tool icons changed.",
                tool_name=curr.name,
            )
        )

    if prev.title != curr.title or prev.meta != curr.meta:
        changed_tools.add(curr.name)
        changes.append(
            FieldChange(
                path=f"tools.{curr.name}.metadata",
                change_type="MODIFIED",
                materiality=MaterialityLevel.LOW,
                rule_id="DIFF-TOOL-META",
                reason="Tool title or _meta changed.",
                tool_name=curr.name,
                before_value={"title": prev.title, "_meta": prev.meta},
                after_value={"title": curr.title, "_meta": curr.meta},
            )
        )

    if prev.description != curr.description:
        changed_tools.add(curr.name)
        axes.add("tool_descriptions")
        suspicious = bool(curr.description and _SUSPICIOUS_DESC_RE.search(curr.description))
        changes.append(
            FieldChange(
                path=f"tools.{curr.name}.description",
                change_type="MODIFIED",
                materiality=(
                    MaterialityLevel.CRITICAL if suspicious else MaterialityLevel.SIGNIFICANT
                ),
                rule_id="DIFF-TOOL-DESC-SUSPICIOUS" if suspicious else "DIFF-TOOL-DESC",
                reason=(
                    "Suspicious model-directed instruction detected in description."
                    if suspicious
                    else "Tool description changed."
                ),
                tool_name=curr.name,
                before_value=prev.description,
                after_value=curr.description,
            )
        )

    if prev.input_schema != curr.input_schema:
        changed_tools.add(curr.name)
        axes.add("tool_schemas")
        changes.append(
            FieldChange(
                path=f"tools.{curr.name}.input_schema",
                change_type="MODIFIED",
                materiality=MaterialityLevel.SIGNIFICANT,
                rule_id="DIFF-TOOL-INPUT-SCHEMA",
                reason="Tool inputSchema changed.",
                tool_name=curr.name,
            )
        )

    if prev.output_schema != curr.output_schema:
        changed_tools.add(curr.name)
        axes.add("tool_schemas")
        changes.append(
            FieldChange(
                path=f"tools.{curr.name}.output_schema",
                change_type="MODIFIED",
                materiality=MaterialityLevel.SIGNIFICANT,
                rule_id="DIFF-TOOL-OUTPUT-SCHEMA",
                reason="Tool outputSchema changed.",
                tool_name=curr.name,
            )
        )

    if prev.annotations != curr.annotations:
        changed_tools.add(curr.name)
        axes.add("tool_annotations")
        dangerous = _is_dangerous_annotation_flip(prev.annotations, curr.annotations)
        changes.append(
            FieldChange(
                path=f"tools.{curr.name}.annotations",
                change_type="MODIFIED",
                materiality=(
                    MaterialityLevel.CRITICAL if dangerous else MaterialityLevel.SIGNIFICANT
                ),
                rule_id="DIFF-TOOL-ANNOT-FLIP" if dangerous else "DIFF-TOOL-ANNOT",
                reason=(
                    "Dangerous annotation safety-hint flip detected."
                    if dangerous
                    else "Tool annotations changed."
                ),
                tool_name=curr.name,
                before_value=prev.annotations,
                after_value=curr.annotations,
            )
        )


def compute_semantic_diff(
    *,
    prev_config: McpServerDeclaration | None = None,
    curr_config: McpServerDeclaration | None = None,
    prev_manifest: McpManifestParseResult | None = None,
    curr_manifest: McpManifestParseResult | None = None,
    prev_permissions: PermissionDerivationResult | None = None,
    curr_permissions: PermissionDerivationResult | None = None,
) -> SemanticDiffResult:
    """Compare two MCP contract snapshots deterministically without mutating inputs."""
    changes: list[FieldChange] = []
    changed_tools: set[str] = set()
    axes: set[str] = set()

    if prev_config is not None and curr_config is not None:
        _diff_server_configs(prev_config, curr_config, changes, axes)

    prev_tools = {t.name: t for t in prev_manifest.tools} if prev_manifest else {}
    curr_tools = {t.name: t for t in curr_manifest.tools} if curr_manifest else {}

    for name in sorted(set(prev_tools) - set(curr_tools)):
        changed_tools.add(name)
        axes.add("tool_inventory")
        changes.append(
            FieldChange(
                path=f"tools.{name}",
                change_type="REMOVED",
                materiality=MaterialityLevel.SIGNIFICANT,
                rule_id="DIFF-TOOL-REMOVED",
                reason=f"Tool '{name}' was removed.",
                tool_name=name,
            )
        )

    for name in sorted(set(curr_tools) - set(prev_tools)):
        changed_tools.add(name)
        axes.add("tool_inventory")
        changes.append(
            FieldChange(
                path=f"tools.{name}",
                change_type="ADDED",
                materiality=MaterialityLevel.SIGNIFICANT,
                rule_id="DIFF-TOOL-ADDED",
                reason=f"Tool '{name}' was added.",
                tool_name=name,
            )
        )

    for name in sorted(set(prev_tools) & set(curr_tools)):
        _diff_tool(prev_tools[name], curr_tools[name], changes, changed_tools, axes)

    if prev_permissions is not None and curr_permissions is not None:
        prev_scopes = {p.scope for p in prev_permissions.permissions}
        curr_scopes = {p.scope for p in curr_permissions.permissions}
        added_scopes = curr_scopes - prev_scopes
        removed_scopes = prev_scopes - curr_scopes
        if added_scopes or removed_scopes:
            axes.add("permissions")
            high_risk_added = bool(added_scopes & _HIGH_RISK_SCOPES)
            changes.append(
                FieldChange(
                    path="permissions.scopes",
                    change_type="MODIFIED",
                    materiality=(
                        MaterialityLevel.CRITICAL
                        if high_risk_added
                        else MaterialityLevel.SIGNIFICANT
                    ),
                    rule_id="DIFF-PERM-ESCALATION" if high_risk_added else "DIFF-PERM-CHANGED",
                    reason="Derived capability scopes changed.",
                    before_value=sorted(s.value for s in prev_scopes),
                    after_value=sorted(s.value for s in curr_scopes),
                )
            )

    overall = MaterialityLevel.COSMETIC
    for c in changes:
        overall = _max_materiality(overall, c.materiality)

    completeness = _combine_completeness(
        prev_manifest, curr_manifest, prev_permissions, curr_permissions
    )

    if completeness != VerificationCompleteness.VERIFIED:
        reassessment = ReassessmentScope.FULL_REASSESSMENT
    elif overall == MaterialityLevel.CRITICAL:
        reassessment = ReassessmentScope.FULL_REASSESSMENT
    elif overall == MaterialityLevel.SIGNIFICANT:
        reassessment = ReassessmentScope.PERMISSION_REASSESSMENT
    elif overall == MaterialityLevel.LOW:
        reassessment = ReassessmentScope.METADATA_ONLY
    else:
        reassessment = ReassessmentScope.NONE

    return SemanticDiffResult(
        has_changes=bool(changes),
        overall_materiality=overall,
        verification_completeness=completeness,
        reassessment_scope=reassessment,
        changed_tools=tuple(sorted(changed_tools)),
        affected_axes=tuple(sorted(axes)),
        changes=tuple(changes),
    )
