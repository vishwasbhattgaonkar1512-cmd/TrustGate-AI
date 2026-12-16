"""Regression tests for _bounded_request gzip/identity decoding."""

from __future__ import annotations

import gzip
import json

import httpx
import pytest

from trustgate.adapters.http_client import MAX_RESPONSE_BYTES, _bounded_request
from trustgate.security.url_guard import SSRFError


def test_bounded_request_decodes_gzip_once_and_strips_encoding_headers() -> None:
    payload = {"info": {"name": "fastapi", "version": "0.115.0"}}
    compressed = gzip.compress(json.dumps(payload).encode("utf-8"))

    def _handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={
                "Content-Encoding": "gzip",
                "Content-Length": str(len(compressed)),
                "Transfer-Encoding": "chunked",
                "Content-Type": "application/json",
            },
            content=compressed,
        )

    with httpx.Client(transport=httpx.MockTransport(_handler)) as client:
        resp = _bounded_request(
            client, "GET", "https://pypi.org/pypi/fastapi/json", headers={}, extensions={}
        )

    assert resp.status_code == 200
    assert resp.json() == payload
    assert "content-encoding" not in resp.headers
    assert "transfer-encoding" not in resp.headers


def test_bounded_request_identity_and_size_limit() -> None:
    def _ok_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"ok": True})

    with httpx.Client(transport=httpx.MockTransport(_ok_handler)) as client:
        resp = _bounded_request(
            client, "GET", "https://pypi.org/simple/", headers={}, extensions={}
        )
    assert resp.json() == {"ok": True}

    def _big_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"A" * (MAX_RESPONSE_BYTES + 1))

    with httpx.Client(transport=httpx.MockTransport(_big_handler)) as client:
        with pytest.raises(SSRFError, match="maximum allowed size"):
            _bounded_request(client, "GET", "https://pypi.org/big", headers={}, extensions={})
