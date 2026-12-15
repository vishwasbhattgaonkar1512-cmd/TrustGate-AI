"""Tests for A03.2 Static MCP Tools Manifest Parsing."""

import copy

import pytest

from trustgate.mcp_security.manifest_parser import (
    MAX_MANIFEST_BYTES,
    MAX_SCHEMA_DEPTH,
    MAX_SCHEMA_NODES,
    MAX_TOOLS,
    parse_mcp_manifest,
)
from trustgate.mcp_security.models import ManifestCompleteness, McpParseError


def _sample_tool(name: str = "read_file") -> dict[str, object]:
    return {
        "name": name,
        "title": "Read File",
        "description": "Reads a file from disk.",
        "inputSchema": {
            "type": "object",
            "properties": {"path": {"type": "string"}},
            "required": ["path"],
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": True},
        "icons": [{"src": "https://example.com/icon.png"}],
        "_meta": {"version": "1.0"},
    }


def test_direct_and_result_wrapped_and_jsonrpc_manifests() -> None:
    t = _sample_tool()
    r_direct = parse_mcp_manifest({"tools": [t]})
    r_wrapped = parse_mcp_manifest({"result": {"tools": [t], "resultType": "complete"}})
    r_rpc = parse_mcp_manifest({"jsonrpc": "2.0", "id": 1, "result": {"tools": [t]}})

    assert r_direct.completeness == ManifestCompleteness.COMPLETE
    assert r_direct.manifest_fingerprint.digest == r_wrapped.manifest_fingerprint.digest
    assert r_direct.manifest_fingerprint.digest == r_rpc.manifest_fingerprint.digest
    assert r_direct.tools[0].meta == {"version": "1.0"}
    assert r_direct.tools[0].annotations == {"readOnlyHint": True}


def test_empty_manifest_and_case_sensitive_names() -> None:
    empty = parse_mcp_manifest({"tools": []})
    assert empty.tools == ()
    assert empty.completeness == ManifestCompleteness.COMPLETE

    res = parse_mcp_manifest({"tools": [_sample_tool("ReadFile"), _sample_tool("readfile")]})
    assert [t.name for t in res.tools] == ["ReadFile", "readfile"]

    with pytest.raises(McpParseError, match="Duplicate tool name"):
        parse_mcp_manifest({"tools": [_sample_tool("dup"), _sample_tool("dup")]})


def test_pagination_next_cursor_rules() -> None:
    c_null = parse_mcp_manifest({"tools": [_sample_tool()], "nextCursor": None})
    assert c_null.completeness == ManifestCompleteness.COMPLETE

    c_empty = parse_mcp_manifest({"tools": [_sample_tool()], "nextCursor": ""})
    assert c_empty.completeness == ManifestCompleteness.PARTIAL
    assert c_empty.next_cursor == ""
    assert c_empty.warnings

    c_val = parse_mcp_manifest({"tools": [_sample_tool()], "nextCursor": "cursor-abc"})
    assert c_val.completeness == ManifestCompleteness.PARTIAL
    assert c_val.manifest_fingerprint.digest == c_null.manifest_fingerprint.digest

    with pytest.raises(McpParseError, match="nextCursor"):
        parse_mcp_manifest({"tools": [_sample_tool()], "nextCursor": 123})


def test_reordered_tools_same_fingerprint_and_non_mutation() -> None:
    t1 = _sample_tool("alpha")
    t2 = _sample_tool("beta")
    payload = {"tools": [t1, t2]}
    snap = copy.deepcopy(payload)

    r1 = parse_mcp_manifest(payload)
    r2 = parse_mcp_manifest({"tools": [t2, t1]})

    assert payload == snap
    assert [t.name for t in r1.tools] == ["alpha", "beta"]
    assert [t.name for t in r2.tools] == ["beta", "alpha"]
    assert r1.manifest_fingerprint.digest == r2.manifest_fingerprint.digest


def test_schema_validation_and_external_ref_rejected() -> None:
    with pytest.raises(McpParseError, match="inputSchema"):
        parse_mcp_manifest({"tools": [{"name": "t", "inputSchema": {"type": "string"}}]})

    with pytest.raises(McpParseError, match="External or non-local"):
        parse_mcp_manifest(
            {
                "tools": [
                    {
                        "name": "t",
                        "inputSchema": {
                            "type": "object",
                            "properties": {"x": {"$ref": "https://evil.example/schema.json"}},
                        },
                    }
                ]
            }
        )

    local_ref = parse_mcp_manifest(
        {
            "tools": [
                {
                    "name": "t",
                    "inputSchema": {
                        "type": "object",
                        "$defs": {"Item": {"type": "string"}},
                        "oneOf": [{"$ref": "#/$defs/Item"}],
                    },
                    "outputSchema": {"type": "string"},
                }
            ]
        }
    )
    assert local_ref.tools[0].output_schema == {"type": "string"}


def test_resource_limits_and_malformed_inputs() -> None:
    with pytest.raises(McpParseError, match="maximum size"):
        parse_mcp_manifest(b"x" * (MAX_MANIFEST_BYTES + 1))

    with pytest.raises(McpParseError, match="Tool count"):
        parse_mcp_manifest({"tools": [_sample_tool(f"t{i}") for i in range(MAX_TOOLS + 1)]})

    deep: dict[str, object] = {"type": "object"}
    curr = deep
    for _ in range(MAX_SCHEMA_DEPTH + 1):
        nxt: dict[str, object] = {"type": "object"}
        curr["properties"] = nxt
        curr = nxt
    with pytest.raises(McpParseError, match="maximum depth"):
        parse_mcp_manifest({"tools": [{"name": "deep", "inputSchema": deep}]})

    wide = {"type": "object", "properties": {f"k{i}": i for i in range(MAX_SCHEMA_NODES)}}
    with pytest.raises(McpParseError, match="maximum node count"):
        parse_mcp_manifest({"tools": [{"name": "wide", "inputSchema": wide}]})

    with pytest.raises(McpParseError) as exc_utf8:
        parse_mcp_manifest(b"\xff\xfeSECRET_RAW")
    assert "SECRET_RAW" not in str(exc_utf8.value)


def test_draft_2020_12_validation_and_dialect_enforcement() -> None:
    with pytest.raises(McpParseError, match="Draft 2020-12"):
        parse_mcp_manifest(
            {
                "tools": [
                    {
                        "name": "bad_req",
                        "inputSchema": {"type": "object", "required": "not-an-array"},
                    }
                ]
            }
        )

    with pytest.raises(McpParseError, match="Draft 2020-12"):
        parse_mcp_manifest(
            {
                "tools": [
                    {
                        "name": "bad_type",
                        "inputSchema": {"type": "object", "properties": {"x": {"type": 123}}},
                    }
                ]
            }
        )

    with pytest.raises(McpParseError, match="Unsupported JSON Schema"):
        parse_mcp_manifest(
            {
                "tools": [
                    {
                        "name": "old_dialect",
                        "inputSchema": {
                            "$schema": "http://json-schema.org/draft-07/schema#",
                            "type": "object",
                        },
                    }
                ]
            }
        )

    with pytest.raises(McpParseError, match="Draft 2020-12"):
        parse_mcp_manifest(
            {
                "tools": [
                    {
                        "name": "bad_out",
                        "inputSchema": {"type": "object"},
                        "outputSchema": {"type": "invalid_type"},
                    }
                ]
            }
        )

    conditional = parse_mcp_manifest(
        {
            "tools": [
                {
                    "name": "cond_tool",
                    "inputSchema": {
                        "$schema": "https://json-schema.org/draft/2020-12/schema",
                        "type": "object",
                        "if": {"properties": {"mode": {"const": "strict"}}},
                        "then": {"required": ["token"]},
                        "anyOf": [{"required": ["a"]}, {"required": ["b"]}],
                        "allOf": [{"type": "object"}],
                    },
                }
            ]
        }
    )
    assert conditional.tools[0].name == "cond_tool"


def test_jsonrpc_envelope_and_tool_name_and_exact_500_boundaries() -> None:
    with pytest.raises(McpParseError, match="JSON-RPC version"):
        parse_mcp_manifest({"jsonrpc": "1.0", "id": 1, "result": {"tools": []}})

    with pytest.raises(McpParseError, match="id"):
        parse_mcp_manifest({"jsonrpc": "2.0", "result": {"tools": []}})

    with pytest.raises(McpParseError, match="resultType"):
        parse_mcp_manifest({"result": {"tools": [], "resultType": "partial"}})

    name_128 = "a" * 128
    assert parse_mcp_manifest({"tools": [_sample_tool(name_128)]}).tools[0].name == name_128

    with pytest.raises(McpParseError, match="1-128"):
        parse_mcp_manifest({"tools": [_sample_tool("a" * 129)]})

    with pytest.raises(McpParseError, match="1-128"):
        parse_mcp_manifest({"tools": [_sample_tool("bad name with spaces")]})

    exact_500 = parse_mcp_manifest({"tools": [_sample_tool(f"t{i}") for i in range(MAX_TOOLS)]})
    assert len(exact_500.tools) == MAX_TOOLS

    with pytest.raises(McpParseError, match="NaN or Infinity"):
        parse_mcp_manifest(
            {
                "tools": [
                    {
                        "name": "nan_tool",
                        "inputSchema": {"type": "object", "default": float("nan")},
                    }
                ]
            }
        )


def test_ordered_nested_schema_arrays_affect_fingerprint() -> None:
    t1 = _sample_tool("t")
    t2 = _sample_tool("t")
    t1["inputSchema"]["required"] = ["a", "b"]  # type: ignore[index]
    t2["inputSchema"]["required"] = ["b", "a"]  # type: ignore[index]

    assert parse_mcp_manifest({"tools": [t1]}).manifest_fingerprint.digest != (
        parse_mcp_manifest({"tools": [t2]}).manifest_fingerprint.digest
    )
