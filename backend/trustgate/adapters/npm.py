"""npm registry metadata adapter (https://registry.npmjs.org)."""

from urllib.parse import quote

import httpx

from trustgate.adapters.base import build_evidence_block
from trustgate.adapters.http_client import safe_get
from trustgate.core.identity import ComponentType, IdentityError, normalize_source
from trustgate.core.models import EvidenceBlock, EvidenceProvenance, EvidenceStatus
from trustgate.security.url_guard import SSRFError

NPM_ALLOWED_HOSTS = frozenset({"registry.npmjs.org"})


class NpmAdapter:
    """Fetch exact package+version metadata from registry.npmjs.org."""

    def __init__(self, *, transport: httpx.BaseTransport | None = None) -> None:
        self._transport = transport

    def fetch(self, *, package_name: str, version: str) -> EvidenceBlock:
        try:
            norm_name, _ = normalize_source(package_name, ComponentType.NPM_PACKAGE)
        except IdentityError as exc:
            return build_evidence_block(
                kind="npm_registry_metadata",
                source="https://registry.npmjs.org",
                provenance=EvidenceProvenance.UNKNOWN,
                status=EvidenceStatus.FAILED,
                data={"package": package_name, "version": version},
                reason=str(exc),
            )

        encoded_pkg = quote(norm_name, safe="")
        url = f"https://registry.npmjs.org/{encoded_pkg}"

        try:
            resp = safe_get(url, allowed_hosts=NPM_ALLOWED_HOSTS, transport=self._transport)
            if resp.status_code == 404:
                return build_evidence_block(
                    kind="npm_registry_metadata",
                    source=url,
                    provenance=EvidenceProvenance.LIVE_EXTERNAL,
                    status=EvidenceStatus.UNKNOWN,
                    data={"package": norm_name, "version": version},
                    reason="Package not found on npm registry (404).",
                )
            if resp.status_code != 200:
                return build_evidence_block(
                    kind="npm_registry_metadata",
                    source=url,
                    provenance=EvidenceProvenance.LIVE_EXTERNAL,
                    status=EvidenceStatus.FAILED,
                    data={
                        "package": norm_name,
                        "version": version,
                        "status_code": resp.status_code,
                    },
                    reason=f"npm registry returned HTTP {resp.status_code}.",
                )
            payload = resp.json()
        except (SSRFError, httpx.HTTPError, ValueError) as exc:
            return build_evidence_block(
                kind="npm_registry_metadata",
                source=url,
                provenance=EvidenceProvenance.UNKNOWN,
                status=EvidenceStatus.FAILED,
                data={"package": norm_name, "version": version},
                reason=f"npm registry request failed: {type(exc).__name__}",
            )

        if not isinstance(payload, dict) or not isinstance(payload.get("versions"), dict):
            return build_evidence_block(
                kind="npm_registry_metadata",
                source=url,
                provenance=EvidenceProvenance.LIVE_EXTERNAL,
                status=EvidenceStatus.FAILED,
                data={"package": norm_name, "version": version},
                reason="Malformed npm registry response: missing 'versions' object.",
            )

        ver_meta = payload["versions"].get(version)
        if not isinstance(ver_meta, dict):
            return build_evidence_block(
                kind="npm_registry_metadata",
                source=url,
                provenance=EvidenceProvenance.LIVE_EXTERNAL,
                status=EvidenceStatus.UNKNOWN,
                data={"package": norm_name, "version": version},
                reason=f"Requested version '{version}' not found on npm registry.",
            )

        dist = ver_meta.get("dist") if isinstance(ver_meta.get("dist"), dict) else {}
        return build_evidence_block(
            kind="npm_registry_metadata",
            source=url,
            provenance=EvidenceProvenance.LIVE_EXTERNAL,
            status=EvidenceStatus.VERIFIED,
            data={
                "package": norm_name,
                "version": version,
                "integrity": dist.get("integrity"),
                "shasum": dist.get("shasum"),
            },
        )
