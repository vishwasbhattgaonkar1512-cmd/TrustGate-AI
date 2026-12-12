"""Tests for A03.1 MCP Configuration Models and Static Configuration Parsing."""

import copy

import pytest

from trustgate.mcp_security.config_parser import (
    MAX_CONFIG_BYTES,
    MAX_SERVERS,
    parse_mcp_config,
)
from trustgate.mcp_security.models import McpParseError, McpTransport
from trustgate.security.redaction import REDACTION_PLACEHOLDER


def test_valid_stdio_and_url_declarations() -> None:
    cfg = {
        "mcpServers": {
            "FilesystemServer": {
                "command": "node",
                "args": ["server.js", "--readonly"],
                "env": {"API_TOKEN": "dummy-secret-1", "NODE_ENV": "production"},
            },
            "RemoteDocs": {
                "url": "https://user:pass@mcp.example.com/sse?token=q-secret#access_token=f-secret",
                "transport": "streamable-http",
                "headers": {"Authorization": "Bearer dummy-jwt", "X-Custom": "safe"},
            },
        }
    }
    snapshot = copy.deepcopy(cfg)
    result = parse_mcp_config(cfg, tenant_id="tenant-1")

    assert cfg == snapshot
    assert len(result.servers) == 2

    fs = result.servers[0]
    assert fs.transport == McpTransport.STDIO
    assert fs.command == "node"
    assert fs.args == ("server.js", "--readonly")
    assert fs.env_keys == ("API_TOKEN", "NODE_ENV")

    remote = result.servers[1]
    assert remote.transport == McpTransport.STREAMABLE_HTTP
    assert "pass" not in (remote.url or "")
    assert "q-secret" not in (remote.url or "")
    assert "f-secret" not in (remote.url or "")
    assert remote.headers["Authorization"] == REDACTION_PLACEHOLDER
    assert remote.headers["X-Custom"] == "safe"


def test_identity_stability_vs_config_fingerprint_sensitivity() -> None:
    c1 = {"mcpServers": {"Srv": {"command": "node", "args": ["a", "b"], "env": {"K": "s1"}}}}
    c2 = {"mcpServers": {"Srv": {"command": "node", "args": ["a", "b"], "env": {"K": "s2"}}}}
    c3 = {"mcpServers": {"Srv": {"command": "node", "args": ["b", "a"], "env": {"K": "s1"}}}}

    r1 = parse_mcp_config(c1, tenant_id="t1").servers[0]
    r2 = parse_mcp_config(c2, tenant_id="t1").servers[0]
    r3 = parse_mcp_config(c3, tenant_id="t1").servers[0]

    assert r1.identity.logical_key == r2.identity.logical_key == r3.identity.logical_key
    assert r1.config_fingerprint.digest == r2.config_fingerprint.digest
    assert r1.config_fingerprint.digest != r3.config_fingerprint.digest


def test_transport_classification_rules() -> None:
    sse = parse_mcp_config(
        {"mcpServers": {"s": {"url": "https://mcp.example.com/sse", "transport": "sse"}}},
        tenant_id="t1",
    ).servers[0]
    assert sse.transport == McpTransport.LEGACY_HTTP_SSE

    generic = parse_mcp_config(
        {"mcpServers": {"s": {"url": "https://mcp.example.com/mcp", "transport": "http"}}},
        tenant_id="t1",
    ).servers[0]
    assert generic.transport == McpTransport.UNKNOWN
    assert generic.warnings


@pytest.mark.parametrize(
    "bad_cfg",
    [
        {"mcpServers": {"s": {}}},
        {"mcpServers": {"s": {"command": "node", "url": "https://a.com"}}},
        {"mcpServers": {"s": {"command": "node", "args": "not-a-list"}}},
        {"mcpServers": {"s": {"command": "node", "env": {"K": 123}}}},
        {"mcpServers": {"s": {"url": "https://a.com", "headers": {"H": 123}}}},
        {"mcpServers": {"s": {"command": "node", "unknownClientFlag": True}}},
    ],
)
def test_malformed_and_unsupported_declarations_rejected(bad_cfg: dict[str, object]) -> None:
    with pytest.raises(McpParseError):
        parse_mcp_config(bad_cfg, tenant_id="t1")


def test_resource_limits_enforced() -> None:
    oversized = b"x" * (MAX_CONFIG_BYTES + 1)
    with pytest.raises(McpParseError, match="maximum size"):
        parse_mcp_config(oversized, tenant_id="t1")

    too_many = {"mcpServers": {f"s{i}": {"command": "node"} for i in range(MAX_SERVERS + 1)}}
    with pytest.raises(McpParseError, match="Server count"):
        parse_mcp_config(too_many, tenant_id="t1")


def test_direct_fingerprint_mcp_config_url_sanitisation() -> None:
    from trustgate.mcp_security.fingerprinting import fingerprint_mcp_config

    p1 = {
        "server_name": "RemoteDocs",
        "url": "https://user:secret-one@mcp.example.com/sse?token=q1&mode=fast#access_token=f1",
        "env": {"K": "s1"},
    }
    p2 = {
        "server_name": "RemoteDocs",
        "url": "https://user:secret-two@mcp.example.com/sse?token=q2&mode=fast#access_token=f2",
        "env": {"K": "s2"},
    }
    p3 = {
        "server_name": "RemoteDocs",
        "url": "https://user:secret-one@mcp.example.com/sse?token=q1&mode=slow#access_token=f1",
        "env": {"K": "s1"},
    }
    snap = copy.deepcopy(p1)

    r1 = fingerprint_mcp_config(p1)
    r2 = fingerprint_mcp_config(p2)
    r3 = fingerprint_mcp_config(p3)

    assert p1 == snap
    assert r1.digest == r2.digest
    assert r1.digest != r3.digest


def test_max_args_and_max_string_length_boundaries() -> None:
    from trustgate.mcp_security.config_parser import MAX_ARGS, MAX_STRING_LENGTH

    ok_args = {"mcpServers": {"s": {"command": "node", "args": ["a"] * MAX_ARGS}}}
    assert len(parse_mcp_config(ok_args, tenant_id="t1").servers[0].args) == MAX_ARGS

    bad_args = {"mcpServers": {"s": {"command": "node", "args": ["a"] * (MAX_ARGS + 1)}}}
    with pytest.raises(McpParseError, match="args exceeds maximum count"):
        parse_mcp_config(bad_args, tenant_id="t1")

    ok_str = {"mcpServers": {"s": {"command": "c" * MAX_STRING_LENGTH}}}
    parsed_cmd = parse_mcp_config(ok_str, tenant_id="t1").servers[0].command or ""
    assert len(parsed_cmd) == MAX_STRING_LENGTH

    bad_str = {"mcpServers": {"s": {"command": "c" * (MAX_STRING_LENGTH + 1)}}}
    with pytest.raises(McpParseError, match="exceeds maximum length"):
        parse_mcp_config(bad_str, tenant_id="t1")


def test_invalid_utf8_and_json_do_not_leak_secrets() -> None:
    bad_utf8 = b"\xff\xfeSECRET_BYTES_123"
    with pytest.raises(McpParseError) as exc_utf8:
        parse_mcp_config(bad_utf8, tenant_id="t1")
    assert "SECRET_BYTES_123" not in str(exc_utf8.value)

    bad_json = '{"mcpServers": {"s": {"env": {"TOKEN": "SECRET_JSON_456"'
    with pytest.raises(McpParseError) as exc_json:
        parse_mcp_config(bad_json, tenant_id="t1")
    assert "SECRET_JSON_456" not in str(exc_json.value)
