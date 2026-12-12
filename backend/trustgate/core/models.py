"""Domain vocabulary and typed evidence models for TrustGate AI.

Purpose:
    Define the authoritative enums and EvidenceBlock model used across
    assessment, policy evaluation, and audit records.

Dependencies:
    Standard library + Pydantic v2 only. Independent of API, DB, and adapters.
"""

import math
from datetime import datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class EvidenceStatus(StrEnum):
    """Verification state of an evidence record."""

    VERIFIED = "VERIFIED"
    UNKNOWN = "UNKNOWN"
    FAILED = "FAILED"


class EvidenceProvenance(StrEnum):
    """Origin classification of an evidence record."""

    LIVE_EXTERNAL = "LIVE_EXTERNAL"
    FIXTURE = "FIXTURE"
    STUBBED = "STUBBED"
    UNKNOWN = "UNKNOWN"


class ScopeConfidence(StrEnum):
    """Confidence level for declared or inferred capability scopes."""

    DECLARED = "DECLARED"
    INFERRED = "INFERRED"
    UNKNOWN = "UNKNOWN"


class DecisionVerdict(StrEnum):
    """Deterministic security decision verdicts (UNKNOWN is never a verdict)."""

    ALLOW = "ALLOW"
    REVIEW = "REVIEW"
    BLOCK = "BLOCK"


def _validate_json_safe(value: Any, *, _depth: int = 0) -> None:
    """Reject arbitrary Python objects, non-string dict keys, and NaN/Infinity."""
    if _depth > 32:
        raise ValueError("Evidence data exceeds maximum nesting depth of 32.")
    if value is None or isinstance(value, (bool, str, int)):
        return
    if isinstance(value, float):
        if math.isnan(value) or math.isinf(value):
            raise ValueError("Evidence data must not contain NaN or Infinity.")
        return
    if isinstance(value, list):
        for item in value:
            _validate_json_safe(item, _depth=_depth + 1)
        return
    if isinstance(value, dict):
        for k, v in value.items():
            if not isinstance(k, str):
                raise ValueError("Evidence data object keys must be strings.")
            _validate_json_safe(v, _depth=_depth + 1)
        return
    raise ValueError(f"Unsupported type in evidence data: {type(value).__name__}")


class EvidenceBlock(BaseModel):
    """Typed, provenance-aware evidence record."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    kind: str = Field(..., min_length=1)
    source: str = Field(..., min_length=1)
    provenance: EvidenceProvenance
    status: EvidenceStatus
    data: dict[str, Any]
    reason: str | None = None
    hash: str | None = Field(default=None, min_length=64, max_length=64)
    retrieved_at: datetime | None = None

    @field_validator("data")
    @classmethod
    def validate_data_is_json_safe(cls, value: dict[str, Any]) -> dict[str, Any]:
        """Ensure evidence data contains only JSON-safe primitives."""
        _validate_json_safe(value)
        return value

    @model_validator(mode="after")
    def validate_reason_for_non_verified(self) -> "EvidenceBlock":
        """Require an explanation when evidence status is UNKNOWN or FAILED."""
        if self.status in {EvidenceStatus.UNKNOWN, EvidenceStatus.FAILED}:
            if not self.reason or not self.reason.strip():
                raise ValueError(
                    f"reason is required when evidence status is {self.status.value}."
                )
        return self
