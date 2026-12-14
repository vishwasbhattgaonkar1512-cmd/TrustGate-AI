"""Tests for Phase 12.5A GitHub MCP demo fixtures and idempotent seed."""

from trustgate.core.canonical import canonicalise_bytes
from trustgate.core.fingerprint import hash_canonical_bytes
from trustgate.core.identity import ComponentType, build_component_identity
from trustgate.core.models import (
    EvidenceBlock,
    EvidenceProvenance,
    EvidenceStatus,
)
from trustgate.core.policy import evaluate_policy
from trustgate.fixtures.github_mcp_demo import (
    GITHUB_MCP_CONFIG,
    GITHUB_MCP_MANIFEST_V141,
    GITHUB_MCP_MANIFEST_V142,
    GITHUB_MCP_RESOURCE_MAPPINGS,
    GITHUB_MCP_SOURCE,
    build_fixture_evidence_blocks,
)
from trustgate.mcp_security.config_parser import parse_mcp_config
from trustgate.mcp_security.manifest_parser import parse_mcp_manifest
from trustgate.mcp_security.permission_deriver import derive_mcp_permissions
from trustgate.mcp_security.semantic_diff import compute_semantic_diff


def test_github_mcp_fixtures_identity_diff_and_policy() -> None:
    cfg = parse_mcp_config(GITHUB_MCP_CONFIG, tenant_id="demo-trustgate")
    m141 = parse_mcp_manifest(GITHUB_MCP_MANIFEST_V141)
    m142 = parse_mcp_manifest(GITHUB_MCP_MANIFEST_V142)
    assert len(cfg.servers) == 1
    assert len(m141.tools) == 3
    assert len(m142.tools) == 4

    id1 = build_component_identity(
        tenant_id="demo-trustgate",
        component_type=ComponentType.MCP_SERVER,
        source=GITHUB_MCP_SOURCE,
    )
    id2 = build_component_identity(
        tenant_id="demo-trustgate",
        component_type=ComponentType.MCP_SERVER,
        source=GITHUB_MCP_SOURCE,
    )
    assert id1.logical_key == id2.logical_key

    fp1 = hash_canonical_bytes(canonicalise_bytes(GITHUB_MCP_MANIFEST_V141)).digest
    fp2 = hash_canonical_bytes(canonicalise_bytes(GITHUB_MCP_MANIFEST_V142)).digest
    assert fp1 != fp2

    p141 = derive_mcp_permissions(manifest=m141)
    p142 = derive_mcp_permissions(manifest=m142)
    diff = compute_semantic_diff(
        prev_config=cfg.servers[0],
        curr_config=cfg.servers[0],
        prev_manifest=m141,
        curr_manifest=m142,
        prev_permissions=p141,
        curr_permissions=p142,
    )
    assert any("repo:write" in str(c.model_dump()) for c in diff.changes)

    res142 = evaluate_policy(
        component_type=ComponentType.MCP_SERVER,
        evidence_blocks=build_fixture_evidence_blocks(),
        permission_result=p142,
    )
    assert res142.verdict == "REVIEW"
    assert len(res142.findings) >= 1
    assert "repo:write" in str(res142.model_dump())


def test_unknown_evidence_never_allows_and_resource_mappings() -> None:
    unknown_ev = [
        EvidenceBlock(
            kind="OSV_VULNERABILITIES",
            status=EvidenceStatus.UNKNOWN,
            provenance=EvidenceProvenance.FIXTURE,
            source="osv-fixture",
            reason="Unknown",
            data={},
        )
    ]
    res = evaluate_policy(
        component_type=ComponentType.PYPI_PACKAGE,
        evidence_blocks=unknown_ev,
    )
    assert res.verdict != "ALLOW"

    classifications = {
        r["resource_name"]: r["data_classification"] for r in GITHUB_MCP_RESOURCE_MAPPINGS
    }
    assert classifications == {
        "Repository A": "Internal",
        "Repository B": "Confidential",
        "Repository C": "Public",
    }
    assert all(
        r["provenance"] == EvidenceProvenance.FIXTURE.value for r in GITHUB_MCP_RESOURCE_MAPPINGS
    )


def test_failed_mandatory_evidence_never_allows() -> None:
    failed_ev = [
        EvidenceBlock(
            kind="OSV_VULNERABILITIES",
            status=EvidenceStatus.FAILED,
            provenance=EvidenceProvenance.FIXTURE,
            source="osv-fixture",
            reason="Simulated upstream failure",
            data={},
        )
    ]
    res = evaluate_policy(
        component_type=ComponentType.PYPI_PACKAGE,
        evidence_blocks=failed_ev,
    )
    assert res.verdict != "ALLOW"


def test_unmapped_resource_returns_unknown_not_mapped() -> None:
    from trustgate.fixtures.github_mcp_demo import resolve_fixture_resource_mapping

    unmapped = resolve_fixture_resource_mapping("db:admin")
    assert len(unmapped) == 1
    assert unmapped[0]["resource_name"] == "UNKNOWN"
    assert unmapped[0]["data_classification"] == "NOT MAPPED"
