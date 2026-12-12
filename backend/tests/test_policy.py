"""Tests for Phase 7.2.1 Deterministic Policy Engine (fail-closed contract)."""

import pytest

from trustgate.core.identity import ComponentType
from trustgate.core.models import (
    DecisionVerdict,
    EvidenceBlock,
    EvidenceProvenance,
    EvidenceStatus,
    ScopeConfidence,
)
from trustgate.core.policy import POLICY_VERSION, evaluate_policy
from trustgate.mcp_security.permission_deriver import (
    DerivedPermission,
    PermissionDerivationResult,
    PermissionScope,
)


def _ev(
    kind: str = "osv_vulnerability_scan",
    *,
    status: EvidenceStatus = EvidenceStatus.VERIFIED,
    provenance: EvidenceProvenance = EvidenceProvenance.LIVE_EXTERNAL,
    data: dict[str, object] | None = None,
    ev_hash: str = "a" * 64,
) -> EvidenceBlock:
    return EvidenceBlock(
        kind=kind,
        source="https://api.osv.dev/v1/query",
        provenance=provenance,
        status=status,
        data=data or {"vulns": []},
        reason="not verified" if status != EvidenceStatus.VERIFIED else None,
        hash=ev_hash,
    )


def test_mandatory_evidence_and_fail_closed_config() -> None:
    osv_ok = _ev("osv_vulnerability_scan")
    pypi_ok = _ev("pypi_registry_metadata", ev_hash="b" * 64)

    res_ok = evaluate_policy(
        component_type=ComponentType.PYPI_PACKAGE,
        evidence_blocks=[osv_ok, pypi_ok],
    )
    assert res_ok.verdict == DecisionVerdict.ALLOW
    assert res_ok.policy_version == POLICY_VERSION

    # Explicitly empty requirements for non-MCP must not ALLOW
    res_empty_req = evaluate_policy(
        component_type=ComponentType.PYPI_PACKAGE,
        evidence_blocks=[],
        required_live_kinds=frozenset(),
    )
    assert res_empty_req.verdict == DecisionVerdict.REVIEW
    assert "MANDATORY_EVIDENCE_CONFIG_EMPTY" in res_empty_req.rule_ids

    # Missing mandatory evidence -> REVIEW
    res_missing = evaluate_policy(
        component_type=ComponentType.PYPI_PACKAGE,
        evidence_blocks=[osv_ok],
    )
    assert res_missing.verdict == DecisionVerdict.REVIEW
    assert "MANDATORY_EVIDENCE_MISSING" in res_missing.rule_ids

    # UNKNOWN / FAILED / FIXTURE / STUBBED -> never ALLOW
    for bad_ev in (
        _ev(status=EvidenceStatus.UNKNOWN),
        _ev(status=EvidenceStatus.FAILED),
        _ev(provenance=EvidenceProvenance.FIXTURE),
        _ev(provenance=EvidenceProvenance.STUBBED),
        _ev(provenance=EvidenceProvenance.UNKNOWN),
    ):
        res = evaluate_policy(
            component_type=ComponentType.GIT_REPO,
            evidence_blocks=[bad_ev],
        )
        assert res.verdict != DecisionVerdict.ALLOW


@pytest.mark.parametrize(
    ("score", "expected_verdict"),
    [
        (6.9, DecisionVerdict.ALLOW),
        (7.0, DecisionVerdict.REVIEW),
        (8.9, DecisionVerdict.REVIEW),
        (9.0, DecisionVerdict.BLOCK),
        (10.0, DecisionVerdict.BLOCK),
    ],
)
def test_cvss_thresholds(score: float, expected_verdict: DecisionVerdict) -> None:
    ev = _ev(data={"vulns": [{"id": "CVE-2026-0001", "cvss_score": score}]})
    res = evaluate_policy(
        component_type=ComponentType.GIT_REPO,
        evidence_blocks=[ev],
    )
    assert res.verdict == expected_verdict


def test_missing_or_invalid_cvss_triggers_review() -> None:
    ev_missing = _ev(data={"vulns": [{"id": "CVE-1"}]})
    assert (
        evaluate_policy(
            component_type=ComponentType.GIT_REPO, evidence_blocks=[ev_missing]
        ).verdict
        == DecisionVerdict.REVIEW
    )

    ev_invalid = _ev(data={"vulns": [{"id": "CVE-2", "cvss_score": 11.5}]})
    assert (
        evaluate_policy(
            component_type=ComponentType.GIT_REPO, evidence_blocks=[ev_invalid]
        ).verdict
        == DecisionVerdict.REVIEW
    )


def test_mcp_missing_permission_result_fails_closed() -> None:
    res = evaluate_policy(
        component_type=ComponentType.MCP_SERVER,
        evidence_blocks=[],
        permission_result=None,
    )
    assert res.verdict == DecisionVerdict.REVIEW
    assert "MCP_PERMISSION_EVIDENCE_MISSING" in res.rule_ids


@pytest.mark.parametrize(
    "scope",
    [
        PermissionScope.REPO_WRITE,
        PermissionScope.FS_WRITE,
        PermissionScope.EXEC_COMMAND,
        PermissionScope.NET_EGRESS,
        PermissionScope.DB_WRITE,
        PermissionScope.SECRETS_READ,
    ],
)
def test_all_six_sensitive_mcp_permissions_trigger_review(scope: PermissionScope) -> None:
    perm_res = PermissionDerivationResult(
        permissions=(
            DerivedPermission(
                scope=scope,
                confidence=ScopeConfidence.INFERRED,
                rule_id="PERM-INF-TEST",
                tool_name="t",
                reason="Sensitive permission",
                evidence=_ev(kind="mcp_tool_signature"),
            ),
        ),
        contract_coverage=EvidenceStatus.VERIFIED,
    )
    res = evaluate_policy(
        component_type=ComponentType.MCP_SERVER,
        evidence_blocks=[],
        permission_result=perm_res,
    )
    assert res.verdict == DecisionVerdict.REVIEW
    assert "MCP_SENSITIVE_PERMISSION" in res.rule_ids


def test_precedence_order_independence_and_100x_determinism() -> None:
    ev_crit = _ev(
        data={"vulns": [{"id": "CVE-CRIT", "cvss_score": 9.8}]},
        ev_hash="b" * 64,
    )
    ev_high = _ev(
        data={"vulns": [{"id": "CVE-HIGH", "cvss_score": 7.5}]},
        ev_hash="c" * 64,
    )
    r1 = evaluate_policy(
        component_type=ComponentType.GIT_REPO,
        evidence_blocks=[ev_crit, ev_high],
    )
    r2 = evaluate_policy(
        component_type=ComponentType.GIT_REPO,
        evidence_blocks=[ev_high, ev_crit],
    )
    assert r1 == r2
    assert r1.verdict == DecisionVerdict.BLOCK
    assert "VULN_CRITICAL_CVSS" in r1.rule_ids
    assert "VULN_HIGH_CVSS" in r1.rule_ids

    for _ in range(100):
        assert (
            evaluate_policy(
                component_type=ComponentType.GIT_REPO,
                evidence_blocks=[ev_crit, ev_high],
            )
            == r1
        )
