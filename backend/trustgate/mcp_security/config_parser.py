"""Static parser for MCP client `mcpServers` configurations.

Security Boundary:
    Operates strictly on supplied data. Never executes commands, launches
    processes, connects to URLs, or resolves external schemas.
"""

import json
from typing import Any

from trustgate.core.canonical import CanonicalisationError
from trustgate.core.identity import (
    ComponentType,
    IdentityError,
    build_component_identity,
    normalize_source,
)
from trustgate.mcp_security.fingerprinting import fingerprint_mcp_config
from trustgate.mcp_security.models import (
    McpConfigParseResult,
    McpParseError,
    McpServerDeclaration,
    McpTransport,
)
from trustgate.security.redaction import redact_secrets

MAX_CONFIG_BYTES = 1_048_576  # 1 MiB
MAX_SERVERS = 100
MAX_ARGS = 128
MAX_STRING_LENGTH = 4096

_ALLOWED_SERVER_FIELDS = frozenset({"command", "args", "env", "url", "headers", "transport"})


def _check_str(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise McpParseError(f"{field_name} must be a non-empty string.")
    if len(value) > MAX_STRING_LENGTH:
        raise McpParseError(f"{field_name} exceeds maximum length of {MAX_STRING_LENGTH}.")
    return value


def _parse_server_declaration(
    server_name: str,
    raw: Any,
    *,
    tenant_id: str,
) -> McpServerDeclaration:
    _check_str(server_name, "server_name")
    if not isinstance(raw, dict):
        raise McpParseError("Server declaration must be a JSON object.")

    unknown_fields = set(raw.keys()) - _ALLOWED_SERVER_FIELDS
    if unknown_fields:
        raise McpParseError(
            f"Unsupported server configuration fields: {', '.join(sorted(unknown_fields))}."
        )

    has_command = "command" in raw and raw["command"] is not None
    has_url = "url" in raw and raw["url"] is not None
    if has_command == has_url:
        raise McpParseError(
            "Server declaration must specify exactly one of 'command' or 'url'."
        )

    try:
        identity = build_component_identity(
            tenant_id=tenant_id,
            component_type=ComponentType.MCP_SERVER,
            source=server_name,
        )
    except IdentityError as exc:
        raise McpParseError(str(exc)) from exc

    warnings: list[str] = []
    command: str | None = None
    args: tuple[str, ...] = ()
    env_keys: tuple[str, ...] = ()
    sanitized_url: str | None = None
    redacted_headers: dict[str, str] = {}

    if has_command:
        command = _check_str(raw["command"], "command")
        raw_transport = raw.get("transport")
        if raw_transport is not None and str(raw_transport).lower() != "stdio":
            raise McpParseError("Command-based server declaration must use stdio transport.")
        transport = McpTransport.STDIO

        if "args" in raw and raw["args"] is not None:
            raw_args = raw["args"]
            if not isinstance(raw_args, list):
                raise McpParseError("args must be a list of strings.")
            if len(raw_args) > MAX_ARGS:
                raise McpParseError(f"args exceeds maximum count of {MAX_ARGS}.")
            args = tuple(_check_str(a, "arg") for a in raw_args)

        if "env" in raw and raw["env"] is not None:
            raw_env = raw["env"]
            if not isinstance(raw_env, dict):
                raise McpParseError("env must be a JSON object mapping string keys to strings.")
            for k, v in raw_env.items():
                _check_str(k, "env key")
                if not isinstance(v, str):
                    raise McpParseError("env values must be strings.")
            env_keys = tuple(raw_env.keys())
    else:
        raw_url = _check_str(raw["url"], "url")
        if "://" not in raw_url:
            raise McpParseError("url must include a valid scheme and host.")
        try:
            sanitized_url, _ = normalize_source(raw_url, ComponentType.MCP_SERVER)
        except IdentityError as exc:
            raise McpParseError(str(exc)) from exc

        raw_transport = raw.get("transport")
        if raw_transport is None:
            transport = McpTransport.UNKNOWN
            warnings.append("URL transport not explicitly declared; classified as UNKNOWN.")
        else:
            t_norm = _check_str(raw_transport, "transport").strip().lower()
            if t_norm in {"streamable-http", "streamable_http"}:
                transport = McpTransport.STREAMABLE_HTTP
            elif t_norm == "sse":
                transport = McpTransport.LEGACY_HTTP_SSE
            else:
                transport = McpTransport.UNKNOWN
                warnings.append(f"Unrecognized URL transport '{t_norm}'; classified as UNKNOWN.")

        if "headers" in raw and raw["headers"] is not None:
            raw_headers = raw["headers"]
            if not isinstance(raw_headers, dict):
                raise McpParseError("headers must be a JSON object mapping strings to strings.")
            for k, v in raw_headers.items():
                _check_str(k, "header key")
                if not isinstance(v, str):
                    raise McpParseError("header values must be strings.")
            redacted_headers = redact_secrets({"headers": raw_headers})["headers"]

    fp_material: dict[str, Any] = {
        "server_name": server_name,
        "transport": transport.value,
        "command": command,
        "args": list(args),
        "url": sanitized_url,
        "env": raw.get("env") if has_command and raw.get("env") is not None else {},
        "headers": redacted_headers,
    }
    try:
        config_fp = fingerprint_mcp_config(fp_material)
    except (CanonicalisationError, TypeError) as exc:
        raise McpParseError("Failed to fingerprint MCP server configuration.") from exc

    return McpServerDeclaration(
        server_name=server_name,
        identity=identity,
        transport=transport,
        command=command,
        args=args,
        env_keys=env_keys,
        url=sanitized_url,
        headers=redacted_headers,
        config_fingerprint=config_fp,
        warnings=tuple(warnings),
    )


def parse_mcp_config(
    raw_input: str | bytes | dict[str, Any],
    *,
    tenant_id: str,
) -> McpConfigParseResult:
    """Statically parse and fingerprint an MCP `mcpServers` configuration."""
    if not isinstance(tenant_id, str) or not tenant_id.strip():
        raise McpParseError("tenant_id must be a non-empty string.")

    if isinstance(raw_input, bytes):
        if len(raw_input) > MAX_CONFIG_BYTES:
            raise McpParseError(f"Configuration exceeds maximum size of {MAX_CONFIG_BYTES} bytes.")
        try:
            data = json.loads(raw_input.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise McpParseError("Invalid UTF-8 or JSON configuration payload.") from exc
    elif isinstance(raw_input, str):
        if len(raw_input.encode("utf-8")) > MAX_CONFIG_BYTES:
            raise McpParseError(f"Configuration exceeds maximum size of {MAX_CONFIG_BYTES} bytes.")
        try:
            data = json.loads(raw_input)
        except json.JSONDecodeError as exc:
            raise McpParseError("Invalid JSON configuration payload.") from exc
    elif isinstance(raw_input, dict):
        data = raw_input
    else:
        raise McpParseError("Configuration input must be JSON str, bytes, or dict.")

    if not isinstance(data, dict) or "mcpServers" not in data:
        raise McpParseError("Configuration must be a JSON object containing 'mcpServers'.")

    servers_map = data["mcpServers"]
    if not isinstance(servers_map, dict):
        raise McpParseError("'mcpServers' must be a JSON object.")
    if len(servers_map) > MAX_SERVERS:
        raise McpParseError(f"Server count exceeds maximum limit of {MAX_SERVERS}.")

    parsed = tuple(
        _parse_server_declaration(name, decl, tenant_id=tenant_id)
        for name, decl in servers_map.items()
    )
    return McpConfigParseResult(servers=parsed)
