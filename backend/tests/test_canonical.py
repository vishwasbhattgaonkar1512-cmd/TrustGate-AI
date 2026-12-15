"""Tests for A02.3 Deterministic JSON Canonicalisation Engine."""

import copy
from datetime import UTC, datetime
from decimal import Decimal

import pytest

from trustgate.core.canonical import (
    CANONICAL_VERSION,
    MAX_CANONICAL_DEPTH,
    CanonicalisationError,
    canonicalise_bytes,
    canonicalise_json,
)


def test_version_and_depth_constants() -> None:
    assert CANONICAL_VERSION == "1.0.0"
    assert MAX_CANONICAL_DEPTH == 32


def test_object_key_ordering_and_nested_invariance() -> None:
    a = {"b": 2, "a": 1, "nested": {"z": True, "m": "hello", "α": 10}}
    b = {"nested": {"α": 10, "m": "hello", "z": True}, "a": 1, "b": 2}

    assert canonicalise_json(a) == canonicalise_json(b)
    assert canonicalise_json({"b": 2, "a": 1}) == '{"a":1,"b":2}'


def test_compact_utf8_and_bytes_equivalence() -> None:
    payload = {"greeting": "नमस्ते", "count": 1, "ratio": 1.0}
    text = canonicalise_json(payload)
    raw = canonicalise_bytes(payload)

    assert raw == text.encode("utf-8")
    assert text == '{"count":1,"greeting":"नमस्ते","ratio":1.0}'


def test_array_order_preserved_by_default() -> None:
    payload = {"args": ["--port", "8080", "--host", "127.0.0.1"]}
    assert canonicalise_json(payload) == '{"args":["--port","8080","--host","127.0.0.1"]}'


def test_explicit_set_like_paths_sorted_with_duplicates_preserved() -> None:
    payload = {
        "mcpServers": {
            "fs": {"permissions": ["write", "read", "read"]},
            "git": {"args": ["status", "--short"]},
        },
        "other": {"permissions": ["z", "a"]},
    }
    out = canonicalise_json(
        payload,
        set_like_paths=frozenset({("mcpServers", "*", "permissions")}),
    )
    assert '"fs":{"permissions":["read","read","write"]}' in out
    assert '"git":{"args":["status","--short"]}' in out
    assert '"other":{"permissions":["z","a"]}' in out


def test_explicit_volatile_exclusions_only() -> None:
    payload = {
        "retrieved_at": "2026-12-12T00:00:00Z",
        "id": "tool-123",
        "nested": {"retrieved_at": "keep-me", "id": "keep-id"},
    }
    out = canonicalise_json(
        payload,
        excluded_paths=frozenset({("retrieved_at",)}),
    )
    assert out == '{"id":"tool-123","nested":{"id":"keep-id","retrieved_at":"keep-me"}}'


@pytest.mark.parametrize(
    "bad_value",
    [
        float("nan"),
        float("inf"),
        float("-inf"),
        b"bytes",
        (1, 2),
        {1, 2},
        Decimal("1.5"),
        datetime.now(UTC),
        {1: "non-string-key"},
    ],
)
def test_invalid_types_and_non_finite_rejected(bad_value: object) -> None:
    with pytest.raises(CanonicalisationError):
        canonicalise_json({"v": bad_value})


def test_circular_reference_rejected() -> None:
    circular: list[object] = []
    circular.append(circular)
    with pytest.raises(CanonicalisationError, match="Circular reference"):
        canonicalise_json(circular)


def test_max_depth_enforced() -> None:
    valid: object = "leaf"
    for _ in range(MAX_CANONICAL_DEPTH):
        valid = [valid]
    assert canonicalise_json(valid).startswith("[")

    too_deep = [valid]
    with pytest.raises(CanonicalisationError, match="maximum nesting depth"):
        canonicalise_json(too_deep)


def test_string_preservation_and_non_mutation() -> None:
    original = {"description": "  Keep   internal\nwhitespace  ", "items": [3, 1, 2]}
    snapshot = copy.deepcopy(original)
    out = canonicalise_json(original)

    assert original == snapshot
    assert r"  Keep   internal\nwhitespace  " in out
