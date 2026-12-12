"""Pure, deterministic policy engine for TrustGate AI.

Purpose:
    Evaluate normalized EvidenceBlock records and derived MCP permissions
    to produce an authoritative DecisionVerdict (BLOCK > REVIEW > ALLOW)
    with stable rule IDs, explanations, and evidence references.
"""

import math
from collections.abc import Sequence
from typing import Any

from pydantic import BaseModel, ConfigDict

from trustgate.core.identity import ComponentType
from trustgate.core.models import (
    DecisionVerdict,
    EvidenceBlock,
    EvidenceProvenance,
    EvidenceStatus,
)
from trustgate.mcp_security.permission_deriver import (
    PermissionDerivationResult,
    PermissionScope,
)

POLICY_VERSION = "1.0.0"

DEFAULT_REQUIRED_LIVE_EVIDENCE: dict[ComponentType, frozenset[str]] = {
    ComponentType.PYPI_PACKAGE: frozenset({"osv_vulnerability_scan", "pypi_registry_metadata"}),
    ComponentType.NPM_PACKAGE: frozenset({"osv_vulnerability_scan", "npm_registry_metadata"}),
    ComponentType.MCP_SERVER: frozenset(),
    ComponentType.GIT_REPO: frozenset({"osv_vulnerability_scan"}),
}

_SENSITIVE_PERMISSIONS: frozenset[PermissionScope] = frozenset(
    {
        PermissionScope.REPO_WRITE,
        PermissionScope.FS_WRITE,
        PermissionScope.EXEC_COMMAND,
        PermissionScope.NET_EGRESS,
        PermissionScope.DB_WRITE,
        PermissionScope.SECRETS_READ,
    }
)

_VERDICT_PRIORITY = {
    DecisionVerdict.BLOCK: 2,
    DecisionVerdict.REVIEW: 1,
    DecisionVerdict.ALLOW: 0,
}


class PolicyFinding(BaseModel):
    """Immutable finding produced by a deterministic policy rule."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    rule_id: str
    verdict: DecisionVerdict
    reason: str
    evidence_refs: tuple[str, ...] = ()


class PolicyDecision(BaseModel):
    """Immutable deterministic policy evaluation output."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    policy_version: str = POLICY_VERSION
    verdict: DecisionVerdict
    findings: tuple[PolicyFinding, ...]
    rule_ids: tuple[str, ...]
    evidence_refs: tuple[str, ...]
    explanation: str


def _ev_ref(block: EvidenceBlock) -> str:
    return block.hash or f"{block.kind}:{block.source}"


def _extract_cvss_score(vuln: dict[str, Any]) -> float | None:
    """Extract a finite CVSS score in [0.0, 10.0], or None if missing/invalid."""
    raw = vuln.get("cvss_score")
    if isinstance(raw, (int, float)) and not isinstance(raw, bool):
        val = float(raw)
        if math.isfinite(val) and 0.0 <= val <= 10.0:
            return val
        return None

    sev_list = vuln.get("severity")
    if isinstance(sev_list, list):
        for entry in sev_list:
            if isinstance(entry, dict):
                s = entry.get("score")
                if isinstance(s, (int, float)) and not isinstance(s, bool):
                    val = float(s)
                    if math.isfinite(val) and 0.0 <= val <= 10.0:
                        return val
    return None


def evaluate_policy(
    *,
    component_type: ComponentType,
    evidence_blocks: Sequence[EvidenceBlock],
    required_live_kinds: frozenset[str] | None = None,
    permission_result: PermissionDerivationResult | None = None,
) -> PolicyDecision:
    """Evaluate all deterministic policy rules without side effects or AI."""
    findings: list[PolicyFinding] = []
    by_kind: dict[str, list[EvidenceBlock]] = {}
    for block in evidence_blocks:
        by_kind.setdefault(block.kind, []).append(block)

    effective_required = (
        DEFAULT_REQUIRED_LIVE_EVIDENCE[component_type]
        if required_live_kinds is None
        else required_live_kinds
    )

    if component_type != ComponentType.MCP_SERVER and not effective_required:
        findings.append(
            PolicyFinding(
                rule_id="MANDATORY_EVIDENCE_CONFIG_EMPTY",
                verdict=DecisionVerdict.REVIEW,
                reason="Mandatory live evidence requirements cannot be empty.",
            )
        )

    # 1. Mandatory live evidence checks
    for kind in sorted(effective_required):
        blocks = by_kind.get(kind, [])
        if not blocks:
            findings.append(
                PolicyFinding(
                    rule_id="MANDATORY_EVIDENCE_MISSING",
                    verdict=DecisionVerdict.REVIEW,
                    reason=f"Mandatory evidence '{kind}' is missing.",
                )
            )
            continue

        for block in sorted(blocks, key=_ev_ref):
            ref = _ev_ref(block)
            if block.status != EvidenceStatus.VERIFIED:
                findings.append(
                    PolicyFinding(
                        rule_id="MANDATORY_EVIDENCE_UNVERIFIED",
                        verdict=DecisionVerdict.REVIEW,
                        reason=(
                            f"Mandatory evidence '{kind}' has status {block.status.value}."
                        ),
                        evidence_refs=(ref,),
                    )
                )
            elif block.provenance != EvidenceProvenance.LIVE_EXTERNAL:
                findings.append(
                    PolicyFinding(
                        rule_id="MANDATORY_EVIDENCE_NON_LIVE",
                        verdict=DecisionVerdict.REVIEW,
                        reason=(
                            f"Mandatory evidence '{kind}' has non-live provenance "
                            f"{block.provenance.value}."
                        ),
                        evidence_refs=(ref,),
                    )
                )

    # 2. Vulnerability severity rules
    for block in sorted(by_kind.get("osv_vulnerability_scan", []), key=_ev_ref):
        if block.status != EvidenceStatus.VERIFIED:
            continue
        ref = _ev_ref(block)
        vulns = block.data.get("vulns")
        if not isinstance(vulns, list):
            findings.append(
                PolicyFinding(
                    rule_id="VULN_SEVERITY_UNKNOWN",
                    verdict=DecisionVerdict.REVIEW,
                    reason="Vulnerability payload is malformed.",
                    evidence_refs=(ref,),
                )
            )
            continue

        for vuln in vulns:
            if not isinstance(vuln, dict):
                continue
            vid = str(vuln.get("id", "UNKNOWN_VULN"))
            score = _extract_cvss_score(vuln)
            if score is None:
                findings.append(
                    PolicyFinding(
                        rule_id="VULN_SEVERITY_UNKNOWN",
                        verdict=DecisionVerdict.REVIEW,
                        reason=f"Vulnerability {vid} has missing or invalid CVSS score.",
                        evidence_refs=(ref,),
                    )
                )
            elif score >= 9.0:
                findings.append(
                    PolicyFinding(
                        rule_id="VULN_CRITICAL_CVSS",
                        verdict=DecisionVerdict.BLOCK,
                        reason=f"Critical vulnerability {vid} (CVSS {score:.1f} >= 9.0).",
                        evidence_refs=(ref,),
                    )
                )
            elif score >= 7.0:
                findings.append(
                    PolicyFinding(
                        rule_id="VULN_HIGH_CVSS",
                        verdict=DecisionVerdict.REVIEW,
                        reason=f"High vulnerability {vid} (CVSS {score:.1f} >= 7.0).",
                        evidence_refs=(ref,),
                    )
                )

    # 3. MCP permission-risk rules
    if component_type == ComponentType.MCP_SERVER and permission_result is None:
        findings.append(
            PolicyFinding(
                rule_id="MCP_PERMISSION_EVIDENCE_MISSING",
                verdict=DecisionVerdict.REVIEW,
                reason="MCP assessment is missing permission derivation evidence.",
            )
        )
    elif permission_result is not None:
        if permission_result.contract_coverage != EvidenceStatus.VERIFIED:
            findings.append(
                PolicyFinding(
                    rule_id="MCP_PERMISSION_COVERAGE_UNKNOWN",
                    verdict=DecisionVerdict.REVIEW,
                    reason=(
                        "MCP permission contract coverage is "
                        f"{permission_result.contract_coverage.value}."
                    ),
                )
            )
        for perm in sorted(
            permission_result.permissions,
            key=lambda p: (p.scope.value, p.tool_name or "", p.confidence.value),
        ):
            if perm.scope in _SENSITIVE_PERMISSIONS:
                findings.append(
                    PolicyFinding(
                        rule_id="MCP_SENSITIVE_PERMISSION",
                        verdict=DecisionVerdict.REVIEW,
                        reason=(
                            f"Sensitive MCP permission '{perm.scope.value}' "
                            f"({perm.confidence.value}) requires human review."
                        ),
                        evidence_refs=(_ev_ref(perm.evidence),),
                    )
                )

    # Deterministic sorting and precedence: BLOCK > REVIEW > ALLOW
    sorted_findings = tuple(
        sorted(
            findings,
            key=lambda f: (-_VERDICT_PRIORITY[f.verdict], f.rule_id, f.reason),
        )
    )

    final_verdict = DecisionVerdict.ALLOW
    for f in sorted_findings:
        if _VERDICT_PRIORITY[f.verdict] > _VERDICT_PRIORITY[final_verdict]:
            final_verdict = f.verdict

    rule_ids = tuple(dict.fromkeys(f.rule_id for f in sorted_findings))
    all_refs = tuple(
        sorted({ref for f in sorted_findings for ref in f.evidence_refs})
    )
    explanation = (
        "All mandatory evidence verified; no policy risks detected."
        if not sorted_findings
        else "; ".join(f.reason for f in sorted_findings)
    )

    return PolicyDecision(
        policy_version=POLICY_VERSION,
        verdict=final_verdict,
        findings=sorted_findings,
        rule_ids=rule_ids,
        evidence_refs=all_refs,
        explanation=explanation,
    )
