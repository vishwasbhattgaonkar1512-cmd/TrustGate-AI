"""PyPI registry metadata adapter (https://pypi.org)."""

from urllib.parse import quote

import httpx

from trustgate.adapters.base import build_evidence_block
from trustgate.adapters.http_client import safe_get
from trustgate.core.identity import ComponentType, IdentityError, normalize_source
from trustgate.core.models import EvidenceBlock, EvidenceProvenance, EvidenceStatus
from trustgate.security.url_guard import SSRFError

PYPI_ALLOWED_HOSTS = frozenset({"pypi.org"})


class PyPIAdapter:
    """Fetch exact project+version metadata from pypi.org."""

    def __init__(self, *, transport: httpx.BaseTransport | None = None) -> None:
        self._transport = transport

    def fetch(self, *, package_name: str, version: str) -> EvidenceBlock:
        try:
            norm_name, _ = normalize_source(package_name, ComponentType.PYPI_PACKAGE)
        except IdentityError as exc:
            return build_evidence_block(
                kind="pypi_registry_metadata",
                source="https://pypi.org",
                provenance=EvidenceProvenance.UNKNOWN,
                status=EvidenceStatus.FAILED,
                data={"package": package_name, "version": version},
                reason=str(exc),
            )

        encoded_pkg = quote(norm_name, safe="")
        encoded_ver = quote(version, safe="")
        url = f"https://pypi.org/pypi/{encoded_pkg}/{encoded_ver}/json"

        try:
            resp = safe_get(url, allowed_hosts=PYPI_ALLOWED_HOSTS, transport=self._transport)
            if resp.status_code == 404:
                return build_evidence_block(
                    kind="pypi_registry_metadata",
                    source=url,
                    provenance=EvidenceProvenance.LIVE_EXTERNAL,
                    status=EvidenceStatus.UNKNOWN,
                    data={"package": norm_name, "version": version},
                    reason="Package release not found on PyPI (404).",
                )
            if resp.status_code != 200:
                return build_evidence_block(
                    kind="pypi_registry_metadata",
                    source=url,
                    provenance=EvidenceProvenance.LIVE_EXTERNAL,
                    status=EvidenceStatus.FAILED,
                    data={
                        "package": norm_name,
                        "version": version,
                        "status_code": resp.status_code,
                    },
                    reason=f"PyPI returned HTTP {resp.status_code}.",
                )
            payload = resp.json()
        except (SSRFError, httpx.HTTPError, ValueError) as exc:
            return build_evidence_block(
                kind="pypi_registry_metadata",
                source=url,
                provenance=EvidenceProvenance.UNKNOWN,
                status=EvidenceStatus.FAILED,
                data={"package": norm_name, "version": version},
                reason=f"PyPI request failed: {type(exc).__name__}",
            )

        if not isinstance(payload, dict) or not isinstance(payload.get("info"), dict):
            return build_evidence_block(
                kind="pypi_registry_metadata",
                source=url,
                provenance=EvidenceProvenance.LIVE_EXTERNAL,
                status=EvidenceStatus.FAILED,
                data={"package": norm_name, "version": version},
                reason="Malformed PyPI response: missing 'info' object.",
            )

        info = payload["info"]
        ret_name = str(info.get("name", ""))
        ret_ver = str(info.get("version", ""))
        try:
            ret_norm, _ = normalize_source(ret_name, ComponentType.PYPI_PACKAGE)
        except IdentityError:
            ret_norm = ""
        if ret_norm != norm_name or ret_ver != version:
            return build_evidence_block(
                kind="pypi_registry_metadata",
                source=url,
                provenance=EvidenceProvenance.LIVE_EXTERNAL,
                status=EvidenceStatus.FAILED,
                data={"package": norm_name, "version": version},
                reason="PyPI response project/version mismatch.",
            )

        urls = payload.get("urls") if isinstance(payload.get("urls"), list) else []
        digests = [
            {"filename": u.get("filename"), "sha256": u.get("digests", {}).get("sha256")}
            for u in urls
            if isinstance(u, dict) and isinstance(u.get("digests"), dict)
        ]
        return build_evidence_block(
            kind="pypi_registry_metadata",
            source=url,
            provenance=EvidenceProvenance.LIVE_EXTERNAL,
            status=EvidenceStatus.VERIFIED,
            data={"package": norm_name, "version": version, "files": digests},
        )
