"""Tests for A02.1 Evidence models and enums."""

from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from trustgate.core.models import (
    DecisionVerdict,
    EvidenceBlock,
    EvidenceProvenance,
    EvidenceStatus,
    ScopeConfidence,
)


def test_valid_evidence_block() -> None:
    block = EvidenceBlock(
        kind="osv_vulnerability_scan",
        source="https://api.osv.dev/v1/query",
        provenance=EvidenceProvenance.LIVE_EXTERNAL,
        status=EvidenceStatus.VERIFIED,
        data={"vulns": [], "package": "fastapi"},
        retrieved_at=datetime.now(UTC),
    )
    assert block.status == EvidenceStatus.VERIFIED
    assert block.provenance == EvidenceProvenance.LIVE_EXTERNAL
    assert block.data["package"] == "fastapi"


def test_decision_verdict_excludes_unknown() -> None:
    assert {v.value for v in DecisionVerdict} == {"ALLOW", "REVIEW", "BLOCK"}
    assert ScopeConfidence.DECLARED.value == "DECLARED"


def test_invalid_enum_rejected() -> None:
    with pytest.raises(ValidationError):
        EvidenceBlock(
            kind="osv",
            source="osv.dev",
            provenance="UNTRUSTED_SOURCE",  # type: ignore[arg-type]
            status=EvidenceStatus.VERIFIED,
            data={},
        )


def test_missing_required_field_rejected() -> None:
    with pytest.raises(ValidationError):
        EvidenceBlock(  # type: ignore[call-arg]
            kind="osv",
            provenance=EvidenceProvenance.FIXTURE,
            status=EvidenceStatus.VERIFIED,
            data={},
        )


@pytest.mark.parametrize("status", [EvidenceStatus.UNKNOWN, EvidenceStatus.FAILED])
def test_unknown_or_failed_requires_reason(status: EvidenceStatus) -> None:
    with pytest.raises(ValidationError, match="reason is required"):
        EvidenceBlock(
            kind="npm_registry",
            source="registry.npmjs.org",
            provenance=EvidenceProvenance.LIVE_EXTERNAL,
            status=status,
            data={},
            reason="   ",
        )

    block = EvidenceBlock(
        kind="npm_registry",
        source="registry.npmjs.org",
        provenance=EvidenceProvenance.LIVE_EXTERNAL,
        status=status,
        data={},
        reason="Upstream timeout after 5s",
    )
    assert block.reason == "Upstream timeout after 5s"


def test_invalid_evidence_payload_rejected() -> None:
    class ArbitraryObject:
        pass

    with pytest.raises(ValidationError, match="Unsupported type"):
        EvidenceBlock(
            kind="mcp_manifest",
            source="local",
            provenance=EvidenceProvenance.FIXTURE,
            status=EvidenceStatus.VERIFIED,
            data={"bad": ArbitraryObject()},
        )

    with pytest.raises(ValidationError, match="NaN or Infinity"):
        EvidenceBlock(
            kind="mcp_manifest",
            source="local",
            provenance=EvidenceProvenance.FIXTURE,
            status=EvidenceStatus.VERIFIED,
            data={"score": float("nan")},
        )
