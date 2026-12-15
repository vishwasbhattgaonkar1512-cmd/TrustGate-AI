"""Deterministic, evidence-driven MCP permission derivation engine.

Purpose:
    Derive DECLARED, INFERRED, or UNKNOWN capability scopes from operator
    permission manifests and parsed MCP tools/list manifests. Never produces
    ALLOW/REVIEW/BLOCK verdicts and never executes commands or network calls.
"""

import re
from enum import StrEnum

from pydantic import BaseModel, ConfigDict

from trustgate.core.models import (
    EvidenceBlock,
    EvidenceProvenance,
    EvidenceStatus,
    ScopeConfidence,
)
from trustgate.mcp_security.models import (
    ManifestCompleteness,
    McpManifestParseResult,
    McpToolDefinition,
)


class PermissionScope(StrEnum):
    """Canonical MCP capability scopes."""

    FS_READ = "fs:read"
    FS_WRITE = "fs:write"
    REPO_READ = "repo:read"
    REPO_WRITE = "repo:write"
    NET_EGRESS = "net:egress"
    EXEC_COMMAND = "exec:command"
    DB_READ = "db:read"
    DB_WRITE = "db:write"
    SECRETS_READ = "secrets:read"
    UNKNOWN = "unknown"


class DerivedPermission(BaseModel):
    """Evidence-backed derived capability scope."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    scope: PermissionScope
    confidence: ScopeConfidence
    rule_id: str
    tool_name: str | None = None
    reason: str
    evidence: EvidenceBlock


class PermissionDerivationResult(BaseModel):
    """Aggregated permission derivation output for an MCP server."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    permissions: tuple[DerivedPermission, ...]
    contract_coverage: EvidenceStatus
    warnings: tuple[str, ...] = ()


_WRITE_VERBS = frozenset(
    {"write", "create", "delete", "remove", "edit", "update", "mkdir", "push", "merge", "insert"}
)
_READ_VERBS = frozenset(
    {"read", "list", "get", "stat", "search", "find", "select", "diff", "log", "status", "fetch"}
)

_FS_DOMAIN = frozenset({"file", "files", "fs", "path", "dir", "directory", "folder"})
_REPO_DOMAIN = frozenset({"repo", "repository", "git", "branch", "commit", "pr", "pull_request"})
_DB_DOMAIN = frozenset({"db", "database", "sql", "query", "table", "postgres", "sqlite"})
_NET_DOMAIN = frozenset({"http", "https", "url", "webhook", "curl", "web", "network", "api"})
_NET_ACTIONS = frozenset(
    {
        "fetch",
        "get",
        "post",
        "put",
        "patch",
        "delete",
        "send",
        "request",
        "call",
        "invoke",
        "download",
        "upload",
        "connect",
    }
)
_EXEC_TOKENS = frozenset({"exec", "execute", "shell", "bash", "cmd", "subprocess", "run_command"})


def _tokenize_tool(tool: McpToolDefinition) -> set[str]:
    """Extract lowercase identifier tokens from tool name, description, and schema keys."""
    parts = [tool.name, tool.description or ""]
    props = tool.input_schema.get("properties")
    if isinstance(props, dict):
        parts.extend(str(k) for k in props.keys())
    text = " ".join(parts).lower()
    return set(re.findall(r"[a-z0-9_]+", text))


def _infer_tool_permissions(tool: McpToolDefinition) -> list[DerivedPermission]:
    """Apply deterministic domain + action rules to a single tool definition."""
    tokens = _tokenize_tool(tool)
    # Split snake_case tokens into sub-tokens as well
    expanded: set[str] = set()
    for tok in tokens:
        expanded.add(tok)
        expanded.update(tok.split("_"))

    has_write = bool(expanded & _WRITE_VERBS)
    has_read = bool(expanded & _READ_VERBS)
    results: list[DerivedPermission] = []

    def _add(scope: PermissionScope, rule_id: str, reason: str) -> None:
        results.append(
            DerivedPermission(
                scope=scope,
                confidence=ScopeConfidence.INFERRED,
                rule_id=rule_id,
                tool_name=tool.name,
                reason=reason,
                evidence=EvidenceBlock(
                    kind="mcp_tool_signature",
                    source=f"tool:{tool.name}",
                    provenance=EvidenceProvenance.FIXTURE,
                    status=EvidenceStatus.VERIFIED,
                    data={"tool_name": tool.name, "annotations": tool.annotations},
                    reason=reason,
                ),
            )
        )

    if expanded & _FS_DOMAIN:
        if has_write:
            _add(PermissionScope.FS_WRITE, "PERM-INF-FS-WRITE", "Filesystem domain + write action.")
        if has_read:
            _add(PermissionScope.FS_READ, "PERM-INF-FS-READ", "Filesystem domain + read action.")

    if expanded & _REPO_DOMAIN:
        if has_write:
            _add(
                PermissionScope.REPO_WRITE,
                "PERM-INF-REPO-WRITE",
                "Repository domain + write action.",
            )
        if has_read:
            _add(
                PermissionScope.REPO_READ,
                "PERM-INF-REPO-READ",
                "Repository domain + read action.",
            )

    if expanded & _DB_DOMAIN:
        if has_write:
            _add(PermissionScope.DB_WRITE, "PERM-INF-DB-WRITE", "Database domain + write action.")
        if has_read:
            _add(PermissionScope.DB_READ, "PERM-INF-DB-READ", "Database domain + read action.")

    if expanded & _EXEC_TOKENS:
        _add(PermissionScope.EXEC_COMMAND, "PERM-INF-EXEC", "Command execution signature detected.")

    if (expanded & _NET_DOMAIN) and (expanded & _NET_ACTIONS):
        _add(
            PermissionScope.NET_EGRESS,
            "PERM-INF-NET",
            "Network domain + outbound action signature detected.",
        )

    if not results:
        results.append(
            DerivedPermission(
                scope=PermissionScope.UNKNOWN,
                confidence=ScopeConfidence.UNKNOWN,
                rule_id="PERM-UNK-002",
                tool_name=tool.name,
                reason="Tool signature is ambiguous or unmapped.",
                evidence=EvidenceBlock(
                    kind="mcp_tool_signature",
                    source=f"tool:{tool.name}",
                    provenance=EvidenceProvenance.UNKNOWN,
                    status=EvidenceStatus.UNKNOWN,
                    data={"tool_name": tool.name},
                    reason="No deterministic domain + action rule matched.",
                ),
            )
        )
    return results


def derive_mcp_permissions(
    *,
    manifest: McpManifestParseResult | None,
    declared_scopes: tuple[PermissionScope, ...] = (),
) -> PermissionDerivationResult:
    """Derive DECLARED, INFERRED, and UNKNOWN permissions without producing verdicts."""
    permissions: list[DerivedPermission] = []
    warnings: list[str] = []

    for scope in declared_scopes:
        permissions.append(
            DerivedPermission(
                scope=scope,
                confidence=ScopeConfidence.DECLARED,
                rule_id="PERM-DECL-001",
                tool_name=None,
                reason="Explicitly declared in operator permission manifest.",
                evidence=EvidenceBlock(
                    kind="operator_permission_manifest",
                    source="declared_scopes",
                    provenance=EvidenceProvenance.FIXTURE,
                    status=EvidenceStatus.VERIFIED,
                    data={"scope": scope.value},
                    reason="Operator-supplied permission declaration.",
                ),
            )
        )

    if manifest is None:
        return PermissionDerivationResult(
            permissions=tuple(permissions),
            contract_coverage=EvidenceStatus.UNKNOWN,
            warnings=("Tools manifest is missing; contract coverage is UNKNOWN.",),
        )

    coverage = (
        EvidenceStatus.VERIFIED
        if manifest.completeness == ManifestCompleteness.COMPLETE
        else EvidenceStatus.UNKNOWN
    )
    if coverage == EvidenceStatus.UNKNOWN:
        warnings.append("Tools manifest is PARTIAL; contract coverage is UNKNOWN.")

    for tool in manifest.tools:
        permissions.extend(_infer_tool_permissions(tool))

    return PermissionDerivationResult(
        permissions=tuple(permissions),
        contract_coverage=coverage,
        warnings=tuple(warnings),
    )
