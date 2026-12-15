"""Static parser for exported MCP tools/list manifests.

Security Boundary:
    Operates strictly on supplied manifest data. Never connects to MCP servers,
    invokes tools, executes commands, or resolves remote JSON Schema $ref URLs.
"""

import json
import math
import re
from typing import Any

from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError

from trustgate.core.canonical import CanonicalisationError
from trustgate.mcp_security.fingerprinting import fingerprint_mcp_manifest
from trustgate.mcp_security.models import (
    ManifestCompleteness,
    McpManifestParseResult,
    McpParseError,
    McpToolDefinition,
)

MAX_MANIFEST_BYTES = 5_242_880  # 5 MiB
MAX_TOOLS = 500
MAX_SCHEMA_DEPTH = 32
MAX_SCHEMA_NODES = 20_000

_TOOL_NAME_RE = re.compile(r"^[A-Za-z0-9._:/-]{1,128}$")
_SUPPORTED_DIALECTS = frozenset(
    {
        "https://json-schema.org/draft/2020-12/schema",
        "https://json-schema.org/draft/2020-12/schema#",
    }
)
_ALLOWED_TOOL_FIELDS = frozenset(
    {"name", "title", "description", "inputSchema", "outputSchema", "annotations", "icons", "_meta"}
)


def _validate_schema_node(node: Any, *, depth: int, counter: list[int]) -> None:
    """Bounded traversal validating JSON-safety, depth, node count, and $ref."""
    if depth > MAX_SCHEMA_DEPTH:
        raise McpParseError(f"Schema exceeds maximum depth of {MAX_SCHEMA_DEPTH}.")
    counter[0] += 1
    if counter[0] > MAX_SCHEMA_NODES:
        raise McpParseError(f"Schema exceeds maximum node count of {MAX_SCHEMA_NODES}.")

    if node is None or isinstance(node, (bool, str, int)):
        return
    if isinstance(node, float):
        if math.isnan(node) or math.isinf(node):
            raise McpParseError("Schema must not contain NaN or Infinity.")
        return
    if isinstance(node, list):
        for item in node:
            _validate_schema_node(item, depth=depth + 1, counter=counter)
        return
    if isinstance(node, dict):
        for k, v in node.items():
            if not isinstance(k, str):
                raise McpParseError("Schema object keys must be strings.")
            if k in {"$ref", "$dynamicRef"}:
                if not isinstance(v, str) or not v.startswith("#"):
                    raise McpParseError(f"External or non-local {k} is not supported.")
            _validate_schema_node(v, depth=depth + 1, counter=counter)
        return
    raise McpParseError("Unsupported value type in schema.")


def _validate_json_schema(schema: dict[str, Any], *, require_object_root: bool) -> None:
    """Validate bounded structure, dialect, and Draft 2020-12 semantics."""
    _validate_schema_node(schema, depth=0, counter=[0])
    if require_object_root and schema.get("type") != "object":
        raise McpParseError("Tool 'inputSchema' must be an object schema with type 'object'.")
    dialect = schema.get("$schema")
    if dialect is not None and dialect not in _SUPPORTED_DIALECTS:
        raise McpParseError("Unsupported JSON Schema $schema dialect; expected Draft 2020-12.")
    try:
        Draft202012Validator.check_schema(schema)
    except SchemaError as exc:
        raise McpParseError("Invalid JSON Schema Draft 2020-12 definition.") from exc


def _extract_manifest_container(data: Any) -> tuple[dict[str, Any], list[str]]:
    """Extract the tools/nextCursor container from direct or result-wrapped input."""
    if not isinstance(data, dict):
        raise McpParseError("Manifest root must be a JSON object.")

    warnings: list[str] = []
    if "jsonrpc" in data:
        if data.get("jsonrpc") != "2.0":
            raise McpParseError("Unsupported JSON-RPC version; expected '2.0'.")
        if "id" not in data or data["id"] is None or not isinstance(data["id"], (str, int)):
            raise McpParseError("JSON-RPC response must include a valid string or integer 'id'.")
        if "result" not in data or not isinstance(data["result"], dict):
            raise McpParseError("JSON-RPC response must include a 'result' object.")
        container = data["result"]
    elif "result" in data:
        if not isinstance(data["result"], dict):
            raise McpParseError("'result' must be a JSON object.")
        container = data["result"]
    elif "tools" in data:
        container = data
    else:
        raise McpParseError("Manifest must contain 'tools' or 'result'.")

    if "resultType" in container:
        rt = container["resultType"]
        if rt != "complete":
            raise McpParseError(f"Unsupported resultType '{rt}' for tools/list.")

    return container, warnings


def parse_mcp_manifest(raw_input: str | bytes | dict[str, Any]) -> McpManifestParseResult:
    """Statically parse and fingerprint an exported MCP tools/list manifest."""
    if isinstance(raw_input, bytes):
        if len(raw_input) > MAX_MANIFEST_BYTES:
            raise McpParseError(f"Manifest exceeds maximum size of {MAX_MANIFEST_BYTES} bytes.")
        try:
            data = json.loads(raw_input.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise McpParseError("Invalid UTF-8 or JSON manifest payload.") from exc
    elif isinstance(raw_input, str):
        if len(raw_input.encode("utf-8")) > MAX_MANIFEST_BYTES:
            raise McpParseError(f"Manifest exceeds maximum size of {MAX_MANIFEST_BYTES} bytes.")
        try:
            data = json.loads(raw_input)
        except json.JSONDecodeError as exc:
            raise McpParseError("Invalid JSON manifest payload.") from exc
    elif isinstance(raw_input, dict):
        data = raw_input
    else:
        raise McpParseError("Manifest input must be JSON str, bytes, or dict.")

    container, warnings = _extract_manifest_container(data)

    if "tools" not in container or not isinstance(container["tools"], list):
        raise McpParseError("Manifest must contain a 'tools' list.")

    raw_tools = container["tools"]
    if len(raw_tools) > MAX_TOOLS:
        raise McpParseError(f"Tool count exceeds maximum limit of {MAX_TOOLS}.")

    next_cursor: str | None = None
    completeness = ManifestCompleteness.COMPLETE
    if "nextCursor" in container and container["nextCursor"] is not None:
        if not isinstance(container["nextCursor"], str):
            raise McpParseError("nextCursor must be a string or null.")
        next_cursor = container["nextCursor"]
        completeness = ManifestCompleteness.PARTIAL
        warnings.append(
            "Manifest contains nextCursor; additional pages were not fetched (PARTIAL)."
        )

    seen_names: set[str] = set()
    parsed_tools: list[McpToolDefinition] = []
    fp_tools: list[dict[str, Any]] = []

    for raw_tool in raw_tools:
        if not isinstance(raw_tool, dict):
            raise McpParseError("Each tool entry must be a JSON object.")

        unknown = set(raw_tool.keys()) - _ALLOWED_TOOL_FIELDS
        if unknown:
            raise McpParseError(f"Unsupported tool fields: {', '.join(sorted(unknown))}.")

        name = raw_tool.get("name")
        if not isinstance(name, str) or not _TOOL_NAME_RE.fullmatch(name):
            raise McpParseError("Tool 'name' must be 1-128 valid characters.")
        if name in seen_names:
            raise McpParseError(f"Duplicate tool name '{name}' in manifest.")
        seen_names.add(name)

        input_schema = raw_tool.get("inputSchema")
        if not isinstance(input_schema, dict):
            raise McpParseError("Tool 'inputSchema' must be a JSON object.")
        _validate_json_schema(input_schema, require_object_root=True)

        output_schema = raw_tool.get("outputSchema")
        if output_schema is not None:
            if not isinstance(output_schema, dict):
                raise McpParseError("Tool 'outputSchema' must be a JSON object when provided.")
            _validate_json_schema(output_schema, require_object_root=False)

        annotations = raw_tool.get("annotations") or {}
        if not isinstance(annotations, dict):
            raise McpParseError("Tool 'annotations' must be a JSON object.")

        icons = raw_tool.get("icons") or []
        if not isinstance(icons, list) or not all(isinstance(i, dict) for i in icons):
            raise McpParseError("Tool 'icons' must be a list of JSON objects.")

        meta = raw_tool.get("_meta")
        if meta is not None and not isinstance(meta, dict):
            raise McpParseError("Tool '_meta' must be a JSON object.")

        tool_def = McpToolDefinition(
            name=name,
            title=raw_tool.get("title"),
            description=raw_tool.get("description"),
            input_schema=input_schema,
            output_schema=output_schema,
            annotations=annotations,
            icons=tuple(icons),
            meta=meta,
        )
        parsed_tools.append(tool_def)
        fp_tools.append(raw_tool)

    try:
        manifest_fp = fingerprint_mcp_manifest(fp_tools)
    except (CanonicalisationError, ValueError, TypeError) as exc:
        raise McpParseError("Failed to fingerprint tools manifest.") from exc

    return McpManifestParseResult(
        tools=tuple(parsed_tools),
        completeness=completeness,
        next_cursor=next_cursor,
        manifest_fingerprint=manifest_fp,
        warnings=tuple(warnings),
    )
