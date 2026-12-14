"""Deterministic GitHub MCP demonstration fixtures (v1.4.1 -> v1.4.2)."""

from typing import Any

from trustgate.core.models import EvidenceBlock, EvidenceProvenance, EvidenceStatus

GITHUB_MCP_SOURCE = "github-mcp"

GITHUB_MCP_CONFIG: dict[str, Any] = {
    "mcpServers": {
        "github-mcp": {
            "command": "npx",
            "args": ["-y", "@trustgate-demo/github-mcp"],
        }
    }
}

GITHUB_MCP_MANIFEST_V141: dict[str, Any] = {
    "tools": [
        {
            "name": "get_repo_metadata",
            "description": "Read repository metadata and branch info.",
            "inputSchema": {"type": "object", "properties": {"repo": {"type": "string"}}},
        },
        {
            "name": "search_files",
            "description": "Search files in a repository.",
            "inputSchema": {"type": "object", "properties": {"query": {"type": "string"}}},
        },
        {
            "name": "view_issue",
            "description": "View repository issue details.",
            "inputSchema": {"type": "object", "properties": {"issue_id": {"type": "integer"}}},
        },
    ]
}

GITHUB_MCP_MANIFEST_V142: dict[str, Any] = {
    "tools": [
        *GITHUB_MCP_MANIFEST_V141["tools"],
        {
            "name": "write_repo_file",
            "description": "Write and commit files to a repository (repo:write).",
            "inputSchema": {
                "type": "object",
                "properties": {"repo": {"type": "string"}, "path": {"type": "string"}},
            },
        },
    ]
}

GITHUB_MCP_RESOURCE_MAPPINGS: tuple[dict[str, str], ...] = (
    {
        "resource_id": "repo-a",
        "resource_name": "Repository A",
        "resource_type": "git_repository",
        "data_classification": "Internal",
        "component": GITHUB_MCP_SOURCE,
        "capability": "repo:write",
        "mapping_source": "fixture-manifest",
        "provenance": EvidenceProvenance.FIXTURE.value,
    },
    {
        "resource_id": "repo-b",
        "resource_name": "Repository B",
        "resource_type": "git_repository",
        "data_classification": "Confidential",
        "component": GITHUB_MCP_SOURCE,
        "capability": "repo:write",
        "mapping_source": "fixture-manifest",
        "provenance": EvidenceProvenance.FIXTURE.value,
    },
    {
        "resource_id": "repo-c",
        "resource_name": "Repository C",
        "resource_type": "git_repository",
        "data_classification": "Public",
        "component": GITHUB_MCP_SOURCE,
        "capability": "repo:write",
        "mapping_source": "fixture-manifest",
        "provenance": EvidenceProvenance.FIXTURE.value,
    },
)


def build_fixture_evidence_blocks() -> list[EvidenceBlock]:
    """Return controlled fixture-labelled evidence blocks."""
    return [
        EvidenceBlock(
            kind="OSV_VULNERABILITIES",
            status=EvidenceStatus.VERIFIED,
            provenance=EvidenceProvenance.FIXTURE,
            source="osv-fixture",
            reason="No known vulnerabilities in controlled fixture.",
            data={"vulns": []},
        )
    ]


def resolve_fixture_resource_mapping(capability: str) -> list[dict[str, str]]:
    """Demonstration fixture-only lookup; unmapped capabilities return UNKNOWN / NOT MAPPED."""
    matches = [dict(r) for r in GITHUB_MCP_RESOURCE_MAPPINGS if r["capability"] == capability]
    if matches:
        return matches
    return [
        {
            "resource_id": "unknown",
            "resource_name": "UNKNOWN",
            "resource_type": "unknown",
            "data_classification": "NOT MAPPED",
            "component": GITHUB_MCP_SOURCE,
            "capability": capability,
            "mapping_source": "fixture-manifest",
            "provenance": EvidenceProvenance.FIXTURE.value,
        }
    ]
