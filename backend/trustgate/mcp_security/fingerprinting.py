"""Shared redaction-first fingerprinting helper for MCP security."""

from typing import Any

from trustgate.core.canonical import canonicalise_bytes
from trustgate.core.fingerprint import FingerprintResult, hash_canonical_bytes
from trustgate.core.identity import ComponentType, IdentityError, normalize_source
from trustgate.security.redaction import redact_secrets


def _sanitize_url_fields(value: Any) -> Any:
    """Recursively sanitize recognized 'url' fields without mutating input."""
    if isinstance(value, list):
        return [_sanitize_url_fields(item) for item in value]
    if isinstance(value, dict):
        result: dict[str, Any] = {}
        for k, v in value.items():
            if isinstance(k, str) and k.lower() == "url" and isinstance(v, str) and "://" in v:
                try:
                    sanitized, _ = normalize_source(v, ComponentType.MCP_SERVER)
                except IdentityError as exc:
                    raise ValueError("Invalid URL in MCP configuration.") from exc
                result[k] = sanitized
            else:
                result[k] = _sanitize_url_fields(v)
        return result
    return value


def fingerprint_mcp_config(payload: dict[str, Any]) -> FingerprintResult:
    """Sanitize URLs, redact secrets, canonicalise, and SHA-256 fingerprint."""
    url_sanitized = _sanitize_url_fields(payload)
    redacted = redact_secrets(url_sanitized)
    canonical = canonicalise_bytes(redacted)
    return hash_canonical_bytes(canonical)


def fingerprint_mcp_manifest(tools_payload: list[dict[str, Any]]) -> FingerprintResult:
    """Sanitize URLs, redact secrets, canonicalise tools as set-like, and SHA-256 hash."""
    url_sanitized = _sanitize_url_fields({"tools": tools_payload})
    redacted = redact_secrets(url_sanitized)
    canonical = canonicalise_bytes(
        redacted,
        set_like_paths=frozenset({("tools",)}),
    )
    return hash_canonical_bytes(canonical)
