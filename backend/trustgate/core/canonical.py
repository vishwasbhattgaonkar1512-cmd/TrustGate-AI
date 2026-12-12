"""Deterministic JSON canonicalisation engine for TrustGate AI.

Purpose:
    Produce deterministic, compact, UTF-8 canonical JSON representations of
    validated semantic payloads for downstream SHA-256 fingerprinting.

Dependencies:
    Standard library only. Independent of FastAPI, SQLAlchemy, persistence,
    and security redaction modules.
"""

import json
import math
from collections.abc import Iterable
from typing import Any

CANONICAL_VERSION = "1.0.0"
MAX_CANONICAL_DEPTH = 32

PathTuple = tuple[str, ...]


class CanonicalisationError(ValueError):
    """Raised when a payload cannot be safely or deterministically canonicalised."""


def _path_matches(current_path: PathTuple, patterns: Iterable[PathTuple]) -> bool:
    """Return True if current_path matches any exact or wildcard ('*') pattern."""
    for pattern in patterns:
        if len(pattern) != len(current_path):
            continue
        if all(p == "*" or p == c for p, c in zip(pattern, current_path, strict=True)):
            return True
    return False


def _canonicalise_value(
    value: Any,
    *,
    path: PathTuple,
    depth: int,
    seen: set[int],
    set_like_paths: frozenset[PathTuple],
    excluded_paths: frozenset[PathTuple],
) -> Any:
    """Validate and transform a JSON-compatible value into canonical structure."""
    if depth > MAX_CANONICAL_DEPTH:
        raise CanonicalisationError(
            f"Payload exceeds maximum nesting depth of {MAX_CANONICAL_DEPTH}."
        )

    if value is None or isinstance(value, (bool, str, int)):
        return value

    if isinstance(value, float):
        if math.isnan(value) or math.isinf(value):
            raise CanonicalisationError("Non-finite float values (NaN/Infinity) are not allowed.")
        return value

    if isinstance(value, list):
        obj_id = id(value)
        if obj_id in seen:
            raise CanonicalisationError("Circular reference detected in list.")
        seen.add(obj_id)
        try:
            items = [
                _canonicalise_value(
                    item,
                    path=path + (str(idx),),
                    depth=depth + 1,
                    seen=seen,
                    set_like_paths=set_like_paths,
                    excluded_paths=excluded_paths,
                )
                for idx, item in enumerate(value)
            ]
        finally:
            seen.remove(obj_id)

        if _path_matches(path, set_like_paths):
            items.sort(
                key=lambda elem: json.dumps(
                    elem,
                    sort_keys=True,
                    separators=(",", ":"),
                    ensure_ascii=False,
                    allow_nan=False,
                )
            )
        return items

    if isinstance(value, dict):
        obj_id = id(value)
        if obj_id in seen:
            raise CanonicalisationError("Circular reference detected in object.")
        seen.add(obj_id)
        try:
            result: dict[str, Any] = {}
            for k in sorted(value.keys(), key=lambda key: key if isinstance(key, str) else ""):
                if not isinstance(k, str):
                    raise CanonicalisationError("JSON object keys must be strings.")
                child_path = path + (k,)
                if _path_matches(child_path, excluded_paths):
                    continue
                result[k] = _canonicalise_value(
                    value[k],
                    path=child_path,
                    depth=depth + 1,
                    seen=seen,
                    set_like_paths=set_like_paths,
                    excluded_paths=excluded_paths,
                )
            return result
        finally:
            seen.remove(obj_id)

    raise CanonicalisationError(
        f"Unsupported type for canonicalisation: {type(value).__name__}"
    )


def canonicalise_json(
    data: Any,
    *,
    set_like_paths: frozenset[PathTuple] = frozenset(),
    excluded_paths: frozenset[PathTuple] = frozenset(),
) -> str:
    """Return compact, deterministic canonical JSON string for a validated payload.

    Root begins at depth 0. Arrays preserve order unless their exact or wildcard
    path is listed in ``set_like_paths``. Fields are preserved unless their exact
    or wildcard path is listed in ``excluded_paths``.
    """
    normalized = _canonicalise_value(
        data,
        path=(),
        depth=0,
        seen=set(),
        set_like_paths=set_like_paths,
        excluded_paths=excluded_paths,
    )
    return json.dumps(
        normalized,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def canonicalise_bytes(
    data: Any,
    *,
    set_like_paths: frozenset[PathTuple] = frozenset(),
    excluded_paths: frozenset[PathTuple] = frozenset(),
) -> bytes:
    """Return UTF-8 encoded canonical JSON bytes."""
    return canonicalise_json(
        data,
        set_like_paths=set_like_paths,
        excluded_paths=excluded_paths,
    ).encode("utf-8")
