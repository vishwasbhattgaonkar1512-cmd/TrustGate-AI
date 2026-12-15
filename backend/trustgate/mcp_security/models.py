"""Domain models for static MCP configuration parsing.

Purpose:
    Define strict, immutable Pydantic v2 models for parsed MCP server
    declarations and parse results without exposing unredacted credentials.
"""

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from trustgate.core.fingerprint import FingerprintResult
from trustgate.core.identity import ComponentIdentity


class McpTransport(StrEnum):
    """Explicitly classified MCP server transport types."""

    STDIO = "STDIO"
    STREAMABLE_HTTP = "STREAMABLE_HTTP"
    LEGACY_HTTP_SSE = "LEGACY_HTTP_SSE"
    UNKNOWN = "UNKNOWN"


class McpParseError(ValueError):
    """Raised when an MCP configuration fails validation or resource limits."""


class McpServerDeclaration(BaseModel):
    """Immutable, secret-redacted representation of one MCP server declaration."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    server_name: str = Field(..., min_length=1)
    identity: ComponentIdentity
    transport: McpTransport
    command: str | None = None
    args: tuple[str, ...] = ()
    env_keys: tuple[str, ...] = ()
    url: str | None = None
    headers: dict[str, str] = Field(default_factory=dict)
    config_fingerprint: FingerprintResult
    warnings: tuple[str, ...] = ()


class McpConfigParseResult(BaseModel):
    """Result of statically parsing an MCP client configuration."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    servers: tuple[McpServerDeclaration, ...]
    warnings: tuple[str, ...] = ()


class ManifestCompleteness(StrEnum):
    """Completeness state of an exported MCP tools/list manifest."""

    COMPLETE = "COMPLETE"
    PARTIAL = "PARTIAL"


class McpToolDefinition(BaseModel):
    """Immutable representation of an advertised MCP tool."""

    model_config = ConfigDict(frozen=True, extra="forbid", populate_by_name=True)

    name: str = Field(..., min_length=1, max_length=128)
    title: str | None = None
    description: str | None = None
    input_schema: dict[str, Any]
    output_schema: dict[str, Any] | None = None
    annotations: dict[str, Any] = Field(default_factory=dict)
    icons: tuple[dict[str, Any], ...] = ()
    meta: dict[str, Any] | None = Field(default=None, alias="_meta")


class McpManifestParseResult(BaseModel):
    """Result of statically parsing an exported MCP tools/list manifest."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    tools: tuple[McpToolDefinition, ...]
    completeness: ManifestCompleteness
    next_cursor: str | None = None
    manifest_fingerprint: FingerprintResult
    warnings: tuple[str, ...] = ()
