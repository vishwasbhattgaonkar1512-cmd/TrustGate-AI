"""Deterministic SHA-256 fingerprinting for canonicalised bytes.

Purpose:
    Compute SHA-256 digests over pre-redacted, canonicalised UTF-8 bytes and
    bind each digest to the canonicalisation algorithm version.

Security & Dependency Contract:
    Callers MUST supply bytes produced by the approved canonicalisation
    pipeline after required secret redaction. This module never recanonicalises
    input and remains independent of trustgate.security, FastAPI, SQLAlchemy,
    and persistence modules.
"""

import hashlib
import re
from typing import Literal

from pydantic import BaseModel, ConfigDict, field_validator

from trustgate.core.canonical import CANONICAL_VERSION

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


class FingerprintError(ValueError):
    """Raised when canonical bytes or version metadata cannot be fingerprinted."""


class FingerprintResult(BaseModel):
    """Immutable SHA-256 fingerprint bound to a canonicalisation version."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    algorithm: Literal["sha256"] = "sha256"
    canonical_version: str
    digest: str

    @field_validator("canonical_version")
    @classmethod
    def validate_canonical_version(cls, value: str) -> str:
        """Ensure canonical_version is a non-empty string."""
        if not isinstance(value, str) or not value.strip():
            raise ValueError("canonical_version must be a non-empty string.")
        return value

    @field_validator("digest")
    @classmethod
    def validate_digest(cls, value: str) -> str:
        """Ensure digest is exactly 64 lowercase hexadecimal characters."""
        if not isinstance(value, str) or not _HEX64_RE.fullmatch(value):
            raise ValueError("digest must be 64 lowercase hexadecimal characters.")
        return value


def hash_canonical_bytes(
    canonical_bytes: bytes,
    *,
    canonical_version: str = CANONICAL_VERSION,
) -> FingerprintResult:
    """Compute a SHA-256 FingerprintResult over exact canonical UTF-8 bytes.

    Callers must supply non-empty ``bytes`` produced by the approved
    redaction -> canonicalisation pipeline.
    """
    if type(canonical_bytes) is not bytes:
        raise FingerprintError(
            f"canonical_bytes must be exact bytes, got {type(canonical_bytes).__name__}."
        )
    if len(canonical_bytes) == 0:
        raise FingerprintError("canonical_bytes must not be empty.")
    if not isinstance(canonical_version, str) or not canonical_version.strip():
        raise FingerprintError("canonical_version must be a non-empty string.")

    digest = hashlib.sha256(canonical_bytes).hexdigest()
    return FingerprintResult(
        algorithm="sha256",
        canonical_version=canonical_version,
        digest=digest,
    )
