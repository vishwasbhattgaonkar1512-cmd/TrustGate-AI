"""Stable, version-independent logical component identity for TrustGate AI.

Purpose:
    Derive deterministic, tenant-scoped logical component identities from
    (tenant_id, component_type, normalized_source) using canonicalisation and
    SHA-256 fingerprinting.

Dependencies:
    trustgate.core.canonical, trustgate.core.fingerprint, Pydantic v2, and
    Python standard library only.
"""

import re
from enum import StrEnum
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from pydantic import BaseModel, ConfigDict, model_validator

from trustgate.core.canonical import canonicalise_bytes
from trustgate.core.fingerprint import hash_canonical_bytes

_PYPI_NAME_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$")
_NPM_UNSCOPED_RE = re.compile(r"^[a-z0-9][a-z0-9._-]*$")
_NPM_SCOPED_RE = re.compile(r"^@[a-z0-9][a-z0-9._-]*/[a-z0-9][a-z0-9._-]*$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_SENSITIVE_QUERY_KEYS = frozenset(
    {"token", "access_token", "refresh_token", "api_key", "apikey", "secret", "password", "auth"}
)


class IdentityError(ValueError):
    """Raised when component identity inputs are invalid or inconsistent."""


class ComponentType(StrEnum):
    """Supported component ecosystem and governance types."""

    NPM_PACKAGE = "NPM_PACKAGE"
    PYPI_PACKAGE = "PYPI_PACKAGE"
    MCP_SERVER = "MCP_SERVER"
    GIT_REPO = "GIT_REPO"


def _compute_logical_key(
    *,
    tenant_id: str,
    component_type: ComponentType,
    normalized_source: str,
) -> str:
    """Compute deterministic SHA-256 logical key from canonical identity material."""
    material = {
        "component_type": component_type.value,
        "normalized_source": normalized_source,
        "tenant_id": tenant_id,
    }
    return hash_canonical_bytes(canonicalise_bytes(material)).digest


def _sanitize_url(raw_url: str, *, lowercase_scheme_host: bool) -> str:
    """Strip userinfo credentials and redact sensitive query parameters from a URL."""
    parts = urlsplit(raw_url)
    if not parts.scheme or not parts.hostname:
        raise IdentityError("URL source must include both scheme and hostname.")

    scheme = parts.scheme.lower() if lowercase_scheme_host else parts.scheme
    host = parts.hostname.lower() if lowercase_scheme_host else parts.hostname
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    netloc = f"{host}:{parts.port}" if parts.port is not None else host

    query = parts.query
    if query:
        sanitized_pairs = [
            (k, "[REDACTED]" if k.lower() in _SENSITIVE_QUERY_KEYS else v)
            for k, v in parse_qsl(query, keep_blank_values=True)
        ]
        query = urlencode(sanitized_pairs)

    return urlunsplit((scheme, netloc, parts.path, query, parts.fragment))


def normalize_source(source: str, component_type: ComponentType) -> tuple[str, str]:
    """Return (normalized_source, sanitized_display_source) for a component."""
    if not isinstance(source, str) or not source.strip():
        raise IdentityError("source must be a non-empty string.")
    if not isinstance(component_type, ComponentType):
        raise IdentityError("Unsupported component_type.")

    trimmed = source.strip()

    if component_type == ComponentType.PYPI_PACKAGE:
        if not _PYPI_NAME_RE.fullmatch(trimmed):
            raise IdentityError("Invalid PyPI package name.")
        normalized = re.sub(r"[-_.]+", "-", trimmed).lower()
        return normalized, trimmed

    if component_type == ComponentType.NPM_PACKAGE:
        if trimmed.startswith("@"):
            if not _NPM_SCOPED_RE.fullmatch(trimmed):
                raise IdentityError("Invalid scoped npm package name.")
        elif not _NPM_UNSCOPED_RE.fullmatch(trimmed):
            raise IdentityError("Invalid npm package name.")
        return trimmed, trimmed

    if component_type == ComponentType.GIT_REPO:
        if "://" not in trimmed:
            raise IdentityError("Git repository source must be a valid URL with scheme.")
        parts = urlsplit(trimmed)
        if parts.scheme.lower() not in {"http", "https", "ssh"}:
            raise IdentityError("Unsupported Git URL scheme.")
        sanitized = _sanitize_url(trimmed, lowercase_scheme_host=True)
        return sanitized, sanitized

    if component_type == ComponentType.MCP_SERVER:
        if "://" in trimmed:
            sanitized = _sanitize_url(trimmed, lowercase_scheme_host=False)
            return sanitized, sanitized
        return trimmed, trimmed

    raise IdentityError("Unsupported component_type.")


class ComponentIdentity(BaseModel):
    """Immutable, version-independent logical component identity."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    logical_key: str
    tenant_id: str
    component_type: ComponentType
    normalized_source: str
    display_source: str

    @model_validator(mode="after")
    def validate_identity_consistency(self) -> "ComponentIdentity":
        """Ensure logical_key is 64-hex and matches the identity fields."""
        if not self.tenant_id.strip():
            raise ValueError("tenant_id must be non-empty.")
        if not self.normalized_source.strip() or not self.display_source.strip():
            raise ValueError("normalized_source and display_source must be non-empty.")
        if not _HEX64_RE.fullmatch(self.logical_key):
            raise ValueError("logical_key must be 64 lowercase hexadecimal characters.")
        expected = _compute_logical_key(
            tenant_id=self.tenant_id,
            component_type=self.component_type,
            normalized_source=self.normalized_source,
        )
        if self.logical_key != expected:
            raise ValueError("logical_key does not match identity fields.")
        return self


def build_component_identity(
    *,
    tenant_id: str,
    component_type: ComponentType,
    source: str,
) -> ComponentIdentity:
    """Build a validated, version-independent ComponentIdentity."""
    if not isinstance(tenant_id, str) or not tenant_id.strip():
        raise IdentityError("tenant_id must be a non-empty string.")
    if not isinstance(component_type, ComponentType):
        raise IdentityError("Unsupported component_type.")

    clean_tenant = tenant_id.strip()
    normalized_source, display_source = normalize_source(source, component_type)
    logical_key = _compute_logical_key(
        tenant_id=clean_tenant,
        component_type=component_type,
        normalized_source=normalized_source,
    )
    return ComponentIdentity(
        logical_key=logical_key,
        tenant_id=clean_tenant,
        component_type=component_type,
        normalized_source=normalized_source,
        display_source=display_source,
    )
