"""Integrated regression tests for A02 domain primitives.

Exercises the real cross-module composition:
    redact_secrets -> canonicalise_bytes -> hash_canonical_bytes
alongside ComponentIdentity and EvidenceBlock without mocking.
"""

import copy

import pytest
from pydantic import ValidationError

from trustgate.core.canonical import (
    CANONICAL_VERSION,
    MAX_CANONICAL_DEPTH,
    CanonicalisationError,
    canonicalise_bytes,
)
from trustgate.core.fingerprint import FingerprintError, hash_canonical_bytes
from trustgate.core.identity import (
    ComponentIdentity,
    ComponentType,
    IdentityError,
    build_component_identity,
)
from trustgate.core.models import (
    DecisionVerdict,
    EvidenceBlock,
    EvidenceProvenance,
    EvidenceStatus,
)
from trustgate.security.redaction import REDACTION_PLACEHOLDER, redact_secrets


def _fingerprint_pipeline(
    payload: dict[str, object],
    *,
    set_like_paths: frozenset[tuple[str, ...]] = frozenset(),
    excluded_paths: frozenset[tuple[str, ...]] = frozenset(),
) -> tuple[bytes, str]:
    redacted = redact_secrets(payload)
    canonical = canonicalise_bytes(
        redacted,
        set_like_paths=set_like_paths,
        excluded_paths=excluded_paths,
    )
    result = hash_canonical_bytes(canonical)
    assert result.canonical_version == CANONICAL_VERSION
    return canonical, result.digest


def test_redaction_canonicalisation_fingerprint_pipeline() -> None:
    payload = {
        "retrieved_at": "2026-12-12T00:00:00Z",
        "mcpServers": {
            "fs": {
                "command": "node",
                "args": ["server.js", "--readonly"],
                "env": {"API_TOKEN": "dummy-secret-abc", "NODE_ENV": "prod"},
                "headers": {"Authorization": "Bearer dummy-jwt", "Accept": "application/json"},
            }
        },
    }
    raw_bytes, digest = _fingerprint_pipeline(
        payload,
        excluded_paths=frozenset({("retrieved_at",)}),
    )
    decoded = raw_bytes.decode("utf-8")
    assert "dummy-secret-abc" not in decoded
    assert "dummy-jwt" not in decoded
    assert REDACTION_PLACEHOLDER in decoded
    assert "retrieved_at" not in decoded
    assert len(digest) == 64


def test_different_secrets_produce_identical_redacted_fingerprint() -> None:
    base = {
        "mcpServers": {
            "srv": {
                "command": "python",
                "args": ["-m", "srv"],
                "env": {"API_KEY": "secret-one"},
            }
        }
    }
    changed_secret = copy.deepcopy(base)
    changed_secret["mcpServers"]["srv"]["env"]["API_KEY"] = "secret-two-different"

    _, d1 = _fingerprint_pipeline(base)
    _, d2 = _fingerprint_pipeline(changed_secret)
    assert d1 == d2


def test_security_relevant_change_alters_redacted_fingerprint() -> None:
    p1 = {"mcpServers": {"srv": {"command": "node", "args": ["--read-only"]}}}
    p2 = {"mcpServers": {"srv": {"command": "node", "args": ["--read-write"]}}}

    _, d1 = _fingerprint_pipeline(p1)
    _, d2 = _fingerprint_pipeline(p2)
    assert d1 != d2


def test_set_like_paths_and_ordered_args_in_pipeline() -> None:
    p1 = {
        "b": 2,
        "a": 1,
        "mcpServers": {
            "fs": {
                "args": ["--port", "8080"],
                "permissions": ["write", "read"],
            }
        },
    }
    p2 = {
        "mcpServers": {
            "fs": {
                "permissions": ["read", "write"],
                "args": ["--port", "8080"],
            }
        },
        "a": 1,
        "b": 2,
    }
    p3 = copy.deepcopy(p1)
    p3["mcpServers"]["fs"]["args"] = ["8080", "--port"]

    set_paths = frozenset({("mcpServers", "*", "permissions")})
    _, d1 = _fingerprint_pipeline(p1, set_like_paths=set_paths)
    _, d2 = _fingerprint_pipeline(p2, set_like_paths=set_paths)
    _, d3 = _fingerprint_pipeline(p3, set_like_paths=set_paths)

    assert d1 == d2
    assert d1 != d3


def test_pipeline_non_mutation_and_secret_safe_failures() -> None:
    original = {"token": "dummy-secret-val", "items": [1, 2, 3]}
    snapshot = copy.deepcopy(original)
    _fingerprint_pipeline(original)
    assert original == snapshot

    class SecretObject:
        def __repr__(self) -> str:
            return "RAW_SECRET_999"

    with pytest.raises(TypeError) as exc_info:
        redact_secrets({"token": SecretObject()})
    assert "RAW_SECRET_999" not in str(exc_info.value)


def test_component_identity_and_fingerprint_separation() -> None:
    ident_v1 = build_component_identity(
        tenant_id="tenant-1",
        component_type=ComponentType.PYPI_PACKAGE,
        source="FastAPI",
        registry_source="https://pypi.org/simple",
    )
    ident_v2 = build_component_identity(
        tenant_id="tenant-1",
        component_type=ComponentType.PYPI_PACKAGE,
        source="fastapi",
        registry_source="HTTPS://PyPI.org/simple",
    )
    assert ident_v1.logical_key == ident_v2.logical_key

    _, fp_v1 = _fingerprint_pipeline({"version": "0.115.0", "name": "fastapi"})
    _, fp_v2 = _fingerprint_pipeline({"version": "0.116.0", "name": "fastapi"})
    assert fp_v1 != fp_v2

    evidence = EvidenceBlock(
        kind="pypi_metadata",
        source=ident_v1.display_source,
        provenance=EvidenceProvenance.LIVE_EXTERNAL,
        status=EvidenceStatus.VERIFIED,
        data={"logical_key": ident_v1.logical_key, "fingerprint": fp_v1},
        hash=fp_v1,
    )
    assert evidence.hash == fp_v1
    assert {v.value for v in DecisionVerdict} == {"ALLOW", "REVIEW", "BLOCK"}


def test_adversarial_payloads_fail_safely() -> None:
    deep: object = "leaf"
    for _ in range(MAX_CANONICAL_DEPTH + 1):
        deep = [deep]
    with pytest.raises(CanonicalisationError):
        canonicalise_bytes(deep)

    with pytest.raises(CanonicalisationError):
        canonicalise_bytes({"bad": float("nan")})

    circular: list[object] = []
    circular.append(circular)
    with pytest.raises(CanonicalisationError):
        canonicalise_bytes(circular)

    with pytest.raises(FingerprintError):
        hash_canonical_bytes(b"")

    with pytest.raises(IdentityError):
        build_component_identity(
            tenant_id="t1",
            component_type=ComponentType.GIT_REPO,
            source="not-a-valid-url",
        )

    with pytest.raises(ValidationError):
        ComponentIdentity(
            logical_key="0" * 64,
            tenant_id="t1",
            component_type=ComponentType.PYPI_PACKAGE,
            normalized_source="fastapi",
            display_source="fastapi",
        )
