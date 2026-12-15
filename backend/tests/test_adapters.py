"""Tests for Phase 7.1 Evidence Adapters (OSV, npm, PyPI) and safe_post."""

import json

import httpx
import pytest

from trustgate.adapters.base import build_evidence_block
from trustgate.adapters.http_client import safe_post
from trustgate.adapters.npm import NpmAdapter
from trustgate.adapters.osv import OSVAdapter
from trustgate.adapters.pypi import PyPIAdapter
from trustgate.core.identity import ComponentType
from trustgate.core.models import EvidenceProvenance, EvidenceStatus
from trustgate.security.redaction import REDACTION_PLACEHOLDER
from trustgate.security.url_guard import SSRFError


@pytest.fixture(autouse=True)
def _mock_public_dns(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_getaddrinfo(host: str, port: int, **kwargs: object):
        return [(2, 1, 6, "", ("151.101.0.223", port))]

    monkeypatch.setattr("socket.getaddrinfo", fake_getaddrinfo)


def test_build_evidence_block_redacts_before_hashing() -> None:
    b1 = build_evidence_block(
        kind="test",
        source="fixture",
        provenance=EvidenceProvenance.FIXTURE,
        status=EvidenceStatus.VERIFIED,
        data={"package": "fastapi", "token": "secret-1"},
    )
    b2 = build_evidence_block(
        kind="test",
        source="fixture",
        provenance=EvidenceProvenance.FIXTURE,
        status=EvidenceStatus.VERIFIED,
        data={"package": "fastapi", "token": "secret-2"},
    )
    assert b1.data["token"] == REDACTION_PLACEHOLDER
    assert b1.hash == b2.hash


def test_osv_adapter_vulns_pagination_and_failures() -> None:
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        body = json.loads(request.content.decode("utf-8"))
        assert body["package"] == {"name": "fastapi", "ecosystem": "PyPI"}
        if calls == 1:
            return httpx.Response(
                200,
                json={"vulns": [{"id": "GHSA-1"}], "next_page_token": "p2"},
            )
        return httpx.Response(200, json={"vulns": [{"id": "GHSA-2"}]})

    ev = OSVAdapter(transport=httpx.MockTransport(handler)).fetch(
        component_type=ComponentType.PYPI_PACKAGE,
        package_name="FastAPI",
        version="0.115.0",
    )
    assert ev.status == EvidenceStatus.VERIFIED
    assert ev.provenance == EvidenceProvenance.LIVE_EXTERNAL
    assert [v["id"] for v in ev.data["vulns"]] == ["GHSA-1", "GHSA-2"]

    def err_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(503)

    ev_err = OSVAdapter(transport=httpx.MockTransport(err_handler)).fetch(
        component_type=ComponentType.PYPI_PACKAGE,
        package_name="fastapi",
        version="0.115.0",
    )
    assert ev_err.status == EvidenceStatus.FAILED


def test_npm_adapter_scoped_exact_version_and_not_found() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert "%40scope%2Fpkg" in str(request.url)
        return httpx.Response(
            200,
            json={
                "name": "@scope/pkg",
                "versions": {"1.2.3": {"dist": {"integrity": "sha512-abc"}}},
            },
        )

    ev = NpmAdapter(transport=httpx.MockTransport(handler)).fetch(
        package_name="@scope/pkg", version="1.2.3"
    )
    assert ev.status == EvidenceStatus.VERIFIED
    assert ev.data["integrity"] == "sha512-abc"

    ev_missing_ver = NpmAdapter(transport=httpx.MockTransport(handler)).fetch(
        package_name="@scope/pkg", version="9.9.9"
    )
    assert ev_missing_ver.status == EvidenceStatus.UNKNOWN


def test_pypi_adapter_exact_release_and_mismatch() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "info": {"name": "FastAPI", "version": "0.115.0"},
                "urls": [{"filename": "fastapi-0.115.0.whl", "digests": {"sha256": "deadbeef"}}],
            },
        )

    ev = PyPIAdapter(transport=httpx.MockTransport(handler)).fetch(
        package_name="fastapi", version="0.115.0"
    )
    assert ev.status == EvidenceStatus.VERIFIED
    assert ev.data["files"][0]["sha256"] == "deadbeef"

    ev_mismatch = PyPIAdapter(transport=httpx.MockTransport(handler)).fetch(
        package_name="fastapi", version="0.999.0"
    )
    assert ev_mismatch.status == EvidenceStatus.FAILED


def test_safe_post_rejects_non_allowlisted_host_and_redirects() -> None:
    with pytest.raises(SSRFError, match="allowlist"):
        safe_post(
            "https://evil.example.com/v1/query",
            json_body={},
            allowed_hosts=frozenset({"api.osv.dev"}),
        )

    def redir(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"Location": "https://api.osv.dev/other"})

    with pytest.raises(SSRFError, match="POST redirects"):
        safe_post(
            "https://api.osv.dev/v1/query",
            json_body={},
            allowed_hosts=frozenset({"api.osv.dev"}),
            transport=httpx.MockTransport(redir),
        )


def test_adapters_handle_timeouts_and_malformed_json() -> None:
    def timeout_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timed out", request=request)

    def bad_json_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"{not-valid-json")

    for transport_fn in (timeout_handler, bad_json_handler):
        t = httpx.MockTransport(transport_fn)
        assert (
            OSVAdapter(transport=t)
            .fetch(
                component_type=ComponentType.PYPI_PACKAGE,
                package_name="fastapi",
                version="0.115.0",
            )
            .status
            == EvidenceStatus.FAILED
        )
        assert NpmAdapter(transport=t).fetch(package_name="lodash", version="4.17.21").status == (
            EvidenceStatus.FAILED
        )
        assert PyPIAdapter(transport=t).fetch(package_name="fastapi", version="0.115.0").status == (
            EvidenceStatus.FAILED
        )


def test_http_client_bounded_streaming_get_and_post(monkeypatch: pytest.MonkeyPatch) -> None:
    from trustgate.adapters import http_client

    monkeypatch.setattr(http_client, "MAX_RESPONSE_BYTES", 10)

    def ok_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"0123456789")

    def too_big_no_cl(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"0123456789X")

    def too_big_misleading_cl(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers={"Content-Length": "5"}, content=b"0123456789X")

    assert (
        http_client.safe_get(
            "https://pypi.org/ok",
            allowed_hosts=frozenset({"pypi.org"}),
            transport=httpx.MockTransport(ok_handler),
        ).status_code
        == 200
    )
    assert (
        http_client.safe_post(
            "https://api.osv.dev/v1/query",
            json_body={},
            allowed_hosts=frozenset({"api.osv.dev"}),
            transport=httpx.MockTransport(ok_handler),
        ).status_code
        == 200
    )

    for bad_fn in (too_big_no_cl, too_big_misleading_cl):
        with pytest.raises(SSRFError, match="maximum allowed size"):
            http_client.safe_get(
                "https://pypi.org/big",
                allowed_hosts=frozenset({"pypi.org"}),
                transport=httpx.MockTransport(bad_fn),
            )
        with pytest.raises(SSRFError, match="maximum allowed size"):
            http_client.safe_post(
                "https://api.osv.dev/v1/query",
                json_body={},
                allowed_hosts=frozenset({"api.osv.dev"}),
                transport=httpx.MockTransport(bad_fn),
            )
