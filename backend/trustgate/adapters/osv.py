"""OSV vulnerability evidence adapter (https://api.osv.dev)."""

from typing import Any

import httpx

from trustgate.adapters.base import build_evidence_block
from trustgate.adapters.http_client import safe_post
from trustgate.core.identity import ComponentType, IdentityError, normalize_source
from trustgate.core.models import EvidenceBlock, EvidenceProvenance, EvidenceStatus
from trustgate.security.url_guard import SSRFError

OSV_URL = "https://api.osv.dev/v1/query"
OSV_ALLOWED_HOSTS = frozenset({"api.osv.dev"})
MAX_OSV_PAGES = 5

_ECOSYSTEM_MAP = {
    ComponentType.PYPI_PACKAGE: "PyPI",
    ComponentType.NPM_PACKAGE: "npm",
}


class OSVAdapter:
    """Query OSV /v1/query for exact package+version vulnerabilities."""

    def __init__(self, *, transport: httpx.BaseTransport | None = None) -> None:
        self._transport = transport

    def fetch(
        self,
        *,
        component_type: ComponentType,
        package_name: str,
        version: str,
    ) -> EvidenceBlock:
        if component_type not in _ECOSYSTEM_MAP:
            return build_evidence_block(
                kind="osv_vulnerability_scan",
                source=OSV_URL,
                provenance=EvidenceProvenance.UNKNOWN,
                status=EvidenceStatus.UNKNOWN,
                data={"package": package_name, "version": version},
                reason=f"Unsupported OSV ecosystem: {component_type.value}",
            )
        try:
            norm_name, _ = normalize_source(package_name, component_type)
        except IdentityError as exc:
            return build_evidence_block(
                kind="osv_vulnerability_scan",
                source=OSV_URL,
                provenance=EvidenceProvenance.UNKNOWN,
                status=EvidenceStatus.FAILED,
                data={"package": package_name, "version": version},
                reason=str(exc),
            )

        ecosystem = _ECOSYSTEM_MAP[component_type]
        all_vulns: list[dict[str, Any]] = []
        page_token: str | None = None

        for _ in range(MAX_OSV_PAGES):
            body: dict[str, Any] = {
                "version": version,
                "package": {"name": norm_name, "ecosystem": ecosystem},
            }
            if page_token is not None:
                body["page_token"] = page_token
            try:
                resp = safe_post(
                    OSV_URL,
                    json_body=body,
                    allowed_hosts=OSV_ALLOWED_HOSTS,
                    transport=self._transport,
                )
                if resp.status_code != 200:
                    return build_evidence_block(
                        kind="osv_vulnerability_scan",
                        source=OSV_URL,
                        provenance=EvidenceProvenance.LIVE_EXTERNAL,
                        status=EvidenceStatus.FAILED,
                        data={
                            "package": norm_name,
                            "version": version,
                            "status_code": resp.status_code,
                        },
                        reason=f"OSV returned HTTP {resp.status_code}.",
                    )
                payload = resp.json()
            except (SSRFError, httpx.HTTPError, ValueError) as exc:
                return build_evidence_block(
                    kind="osv_vulnerability_scan",
                    source=OSV_URL,
                    provenance=EvidenceProvenance.UNKNOWN,
                    status=EvidenceStatus.FAILED,
                    data={"package": norm_name, "version": version},
                    reason=f"OSV query failed: {type(exc).__name__}",
                )

            if not isinstance(payload, dict):
                return build_evidence_block(
                    kind="osv_vulnerability_scan",
                    source=OSV_URL,
                    provenance=EvidenceProvenance.LIVE_EXTERNAL,
                    status=EvidenceStatus.FAILED,
                    data={"package": norm_name, "version": version},
                    reason="Malformed OSV response: expected JSON object.",
                )

            vulns = payload.get("vulns") or []
            if not isinstance(vulns, list):
                return build_evidence_block(
                    kind="osv_vulnerability_scan",
                    source=OSV_URL,
                    provenance=EvidenceProvenance.LIVE_EXTERNAL,
                    status=EvidenceStatus.FAILED,
                    data={"package": norm_name, "version": version},
                    reason="Malformed OSV response: 'vulns' must be a list.",
                )
            all_vulns.extend(v for v in vulns if isinstance(v, dict))

            page_token = payload.get("next_page_token")
            if not page_token:
                return build_evidence_block(
                    kind="osv_vulnerability_scan",
                    source=OSV_URL,
                    provenance=EvidenceProvenance.LIVE_EXTERNAL,
                    status=EvidenceStatus.VERIFIED,
                    data={
                        "ecosystem": ecosystem,
                        "package": norm_name,
                        "version": version,
                        "vulns": all_vulns,
                    },
                )

        return build_evidence_block(
            kind="osv_vulnerability_scan",
            source=OSV_URL,
            provenance=EvidenceProvenance.LIVE_EXTERNAL,
            status=EvidenceStatus.UNKNOWN,
            data={
                "ecosystem": ecosystem,
                "package": norm_name,
                "version": version,
                "vulns": all_vulns,
            },
            reason="OSV pagination exceeded maximum page limit; results are incomplete.",
        )
