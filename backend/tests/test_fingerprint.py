"""Tests for A02.4 SHA-256 Fingerprinting."""

import hashlib

import pytest
from pydantic import ValidationError

from trustgate.core.canonical import CANONICAL_VERSION, canonicalise_bytes
from trustgate.core.fingerprint import (
    FingerprintError,
    FingerprintResult,
    hash_canonical_bytes,
)


def test_deterministic_sha256_and_known_vector() -> None:
    payload = b'{"a":1,"b":2}'
    expected = hashlib.sha256(payload).hexdigest()

    r1 = hash_canonical_bytes(payload)
    r2 = hash_canonical_bytes(payload)

    assert r1 == r2
    assert r1.algorithm == "sha256"
    assert r1.canonical_version == CANONICAL_VERSION
    assert r1.digest == expected
    assert len(r1.digest) == 64


def test_identical_canonical_bytes_same_digest_different_bytes_different_digest() -> None:
    b1 = canonicalise_bytes({"b": 2, "a": 1})
    b2 = canonicalise_bytes({"a": 1, "b": 2})
    b3 = canonicalise_bytes({"a": 1, "b": 3})

    assert hash_canonical_bytes(b1).digest == hash_canonical_bytes(b2).digest
    assert hash_canonical_bytes(b1).digest != hash_canonical_bytes(b3).digest


def test_utf8_multibyte_content() -> None:
    raw = canonicalise_bytes({"greeting": "नमस्ते"})
    result = hash_canonical_bytes(raw)
    assert result.digest == hashlib.sha256(raw).hexdigest()


def test_empty_bytes_rejected() -> None:
    with pytest.raises(FingerprintError, match="must not be empty"):
        hash_canonical_bytes(b"")


@pytest.mark.parametrize(
    "bad_input",
    [
        '{"a":1}',
        None,
        bytearray(b'{"a":1}'),
        object(),
    ],
)
def test_invalid_input_types_rejected(bad_input: object) -> None:
    with pytest.raises(FingerprintError):
        hash_canonical_bytes(bad_input)  # type: ignore[arg-type]


def test_explicit_and_invalid_canonical_version() -> None:
    res = hash_canonical_bytes(b'{"a":1}', canonical_version="2.0.0")
    assert res.canonical_version == "2.0.0"

    with pytest.raises(FingerprintError, match="canonical_version"):
        hash_canonical_bytes(b'{"a":1}', canonical_version="   ")


def test_fingerprint_result_validation_immutability_and_extra_forbid() -> None:
    valid_digest = "a" * 64
    res = FingerprintResult(canonical_version="1.0.0", digest=valid_digest)

    with pytest.raises(ValidationError):
        res.digest = "b" * 64  # type: ignore[misc]

    with pytest.raises(ValidationError):
        FingerprintResult(canonical_version="1.0.0", digest="A" * 64)

    with pytest.raises(ValidationError):
        FingerprintResult(canonical_version="1.0.0", digest="abc")

    with pytest.raises(ValidationError):
        FingerprintResult(
            canonical_version="1.0.0",
            digest=valid_digest,
            extra_field="nope",  # type: ignore[call-arg]
        )


def test_error_messages_do_not_expose_sensitive_input() -> None:
    class SecretObj:
        def __repr__(self) -> str:
            return "SENSITIVE_SECRET_TOKEN_XYZ"

    with pytest.raises(FingerprintError) as exc_info:
        hash_canonical_bytes(SecretObj())  # type: ignore[arg-type]

    assert "SENSITIVE_SECRET_TOKEN_XYZ" not in str(exc_info.value)
