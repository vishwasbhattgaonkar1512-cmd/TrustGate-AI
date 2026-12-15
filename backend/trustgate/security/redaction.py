"""Deterministic secret redaction engine for TrustGate AI.

Purpose:
    Recursively redact sensitive credentials, tokens, API keys, MCP
    environment variable values, and credential-bearing HTTP headers before
    canonicalisation, fingerprinting, logging, or persistence.

Dependencies:
    Standard library only. Independent of FastAPI, SQLAlchemy, and core models.
"""

import re
from typing import Any

REDACTION_PLACEHOLDER = "[REDACTED]"

_SENSITIVE_KEYS: frozenset[str] = frozenset(
    {
        "password",
        "passwd",
        "secret",
        "client_secret",
        "clientsecret",
        "token",
        "access_token",
        "refresh_token",
        "api_key",
        "apikey",
        "x_api_key",
        "authorization",
        "proxy_authorization",
        "credential",
        "credentials",
        "private_key",
        "access_key",
        "cookie",
        "set_cookie",
    }
)


def _normalize_key(key: str) -> str:
    """Normalize a key name for case-insensitive sensitive-field matching."""
    return re.sub(r"[-_\s]+", "_", key.strip().lower())


def _is_sensitive_key(key: str) -> bool:
    """Return True if the normalized key matches an explicit sensitive field."""
    normalized = _normalize_key(key)
    return normalized in _SENSITIVE_KEYS


def _redact_env_mapping(env_map: dict[str, Any]) -> dict[str, Any]:
    """Redact all values inside an MCP env mapping while preserving key names."""
    redacted: dict[str, Any] = {}
    for k, v in env_map.items():
        if not isinstance(k, str):
            raise TypeError("Environment mapping keys must be strings.")
        # Validate nested values for unsupported types without exposing values.
        _validate_supported_type(v)
        redacted[k] = REDACTION_PLACEHOLDER
    return redacted


def _validate_supported_type(value: Any) -> None:
    """Ensure value is JSON-compatible; raise TypeError without leaking values."""
    if value is None or isinstance(value, (bool, int, float, str)):
        return
    if isinstance(value, list):
        for item in value:
            _validate_supported_type(item)
        return
    if isinstance(value, dict):
        for k, v in value.items():
            if not isinstance(k, str):
                raise TypeError("Dictionary keys must be strings.")
            _validate_supported_type(v)
        return
    raise TypeError(f"Unsupported value type for redaction: {type(value).__name__}")


def redact_secrets(payload: Any) -> Any:
    """Recursively redact sensitive values without mutating the input payload."""
    if payload is None or isinstance(payload, (bool, int, float, str)):
        return payload

    if isinstance(payload, list):
        return [redact_secrets(item) for item in payload]

    if isinstance(payload, dict):
        result: dict[str, Any] = {}
        for key, value in payload.items():
            if not isinstance(key, str):
                raise TypeError("Dictionary keys must be strings.")

            norm_key = _normalize_key(key)
            if norm_key == "env" and isinstance(value, dict):
                result[key] = _redact_env_mapping(value)
            elif _is_sensitive_key(key):
                _validate_supported_type(value)
                result[key] = REDACTION_PLACEHOLDER
            else:
                result[key] = redact_secrets(value)
        return result

    raise TypeError(f"Unsupported payload type for redaction: {type(payload).__name__}")
