"""Tests for A02.2 Deterministic Secret Redaction Engine."""

import copy
import json

import pytest

from trustgate.security.redaction import REDACTION_PLACEHOLDER, redact_secrets


def test_sensitive_keys_redacted() -> None:
    payload = {
        "password": "dummy-password-1",
        "api_key": "dummy-api-key-2",
        "access_token": "dummy-access-token-3",
        "refresh_token": "dummy-refresh-token-4",
        "client_secret": "dummy-client-secret-5",
        "private_key": "dummy-private-key-6",
        "authorization": "Bearer dummy-jwt-7",
        "cookie": "session=dummy-cookie-8",
        "service_name": "trustgate-mcp",
    }
    redacted = redact_secrets(payload)

    for key in (
        "password",
        "api_key",
        "access_token",
        "refresh_token",
        "client_secret",
        "private_key",
        "authorization",
        "cookie",
    ):
        assert redacted[key] == REDACTION_PLACEHOLDER
    assert redacted["service_name"] == "trustgate-mcp"


def test_case_insensitive_key_matching() -> None:
    payload = {
        "PASSWORD": "dummy-upper",
        "Api_Key": "dummy-mixed",
        "X-API-KEY": "dummy-header",
        "ClientSecret": "dummy-camel",
        "public_mode": "enabled",
    }
    redacted = redact_secrets(payload)

    assert redacted["PASSWORD"] == REDACTION_PLACEHOLDER
    assert redacted["Api_Key"] == REDACTION_PLACEHOLDER
    assert redacted["X-API-KEY"] == REDACTION_PLACEHOLDER
    assert redacted["ClientSecret"] == REDACTION_PLACEHOLDER
    assert redacted["public_mode"] == "enabled"


def test_mcp_environment_values_fully_redacted() -> None:
    payload = {
        "mcpServers": {
            "example": {
                "command": "node",
                "args": ["server.js"],
                "env": {
                    "API_TOKEN": "dummy-secret",
                    "DATABASE_URL": "postgres://user:pass@host/db",
                    "NODE_ENV": "development",
                },
            }
        }
    }
    redacted = redact_secrets(payload)
    env = redacted["mcpServers"]["example"]["env"]

    assert set(env.keys()) == {"API_TOKEN", "DATABASE_URL", "NODE_ENV"}
    assert env["API_TOKEN"] == REDACTION_PLACEHOLDER
    assert env["DATABASE_URL"] == REDACTION_PLACEHOLDER
    assert env["NODE_ENV"] == REDACTION_PLACEHOLDER
    assert redacted["mcpServers"]["example"]["command"] == "node"
    assert redacted["mcpServers"]["example"]["args"] == ["server.js"]


def test_http_headers_redacted_and_safe_headers_preserved() -> None:
    payload = {
        "headers": {
            "Authorization": "Bearer dummy-token",
            "Proxy-Authorization": "Basic dummy-creds",
            "Cookie": "sid=dummy",
            "Set-Cookie": "sid=dummy; HttpOnly",
            "X-API-Key": "dummy-key",
            "Content-Type": "application/json",
            "User-Agent": "TrustGate/1.0",
        }
    }
    redacted = redact_secrets(payload)
    headers = redacted["headers"]

    assert headers["Authorization"] == REDACTION_PLACEHOLDER
    assert headers["Proxy-Authorization"] == REDACTION_PLACEHOLDER
    assert headers["Cookie"] == REDACTION_PLACEHOLDER
    assert headers["Set-Cookie"] == REDACTION_PLACEHOLDER
    assert headers["X-API-Key"] == REDACTION_PLACEHOLDER
    assert headers["Content-Type"] == "application/json"
    assert headers["User-Agent"] == "TrustGate/1.0"


def test_nested_lists_and_immutability_and_idempotence() -> None:
    original = {
        "servers": [
            {"name": "s1", "token": "dummy-tok-1"},
            {"name": "s2", "credentials": {"user": "u", "pass": "p"}},
        ]
    }
    snapshot = copy.deepcopy(original)

    first = redact_secrets(original)
    second = redact_secrets(first)

    assert original == snapshot
    assert first == second
    serialized = json.dumps(first)
    assert "dummy-tok-1" not in serialized


def test_unsupported_type_raises_without_leaking_secret() -> None:
    class SecretHolder:
        def __repr__(self) -> str:
            return "SUPER_SECRET_VALUE_999"

    with pytest.raises(TypeError) as exc_info:
        redact_secrets({"token": SecretHolder()})

    assert "SUPER_SECRET_VALUE_999" not in str(exc_info.value)
