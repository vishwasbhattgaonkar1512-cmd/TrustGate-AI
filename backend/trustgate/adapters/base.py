"""Common evidence adapter interface and normalized EvidenceBlock builder."""

from datetime import UTC, datetime
from typing import Any, Protocol

from trustgate.core.canonical import canonicalise_bytes
from trustgate.core.fingerprint import hash_canonical_bytes
from trustgate.core.models import EvidenceBlock, EvidenceProvenance, EvidenceStatus
from trustgate.security.redaction import redact_secrets


class EvidenceAdapter(Protocol):
    """Protocol for external evidence adapters."""

    def fetch(self, *args: Any, **kwargs: Any) -> EvidenceBlock: ...


def build_evidence_block(
    *,
    kind: str,
    source: str,
    provenance: EvidenceProvenance,
    status: EvidenceStatus,
    data: dict[str, Any],
    reason: str | None = None,
) -> EvidenceBlock:
    """Redact secrets, canonicalise, hash, and construct an EvidenceBlock."""
    redacted = redact_secrets(data)
    canonical = canonicalise_bytes(redacted)
    payload_hash = hash_canonical_bytes(canonical).digest
    return EvidenceBlock(
        kind=kind,
        source=source,
        provenance=provenance,
        status=status,
        data=redacted,
        reason=reason,
        hash=payload_hash,
        retrieved_at=datetime.now(UTC),
    )
