"""Deterministic SSRF, redirect, and DNS-rebinding regression tests."""

import socket
from contextlib import contextmanager
from typing import Any

import httpx
import pytest

import trustgate.adapters.http_client as http_client_mod
from trustgate.adapters.http_client import safe_get, safe_post
from trustgate.security.url_guard import SSRFError, validate_ip_address, validate_outbound_url


class _FakeStreamResp:
    def __init__(
        self, status_code: int, body: bytes = b"{}", headers: dict[str, str] | None = None
    ):
        self.status_code = status_code
        self._body = body
        self.headers = headers or {}
        self.request = httpx.Request("GET", "https://api.osv.dev")

    @property
    def is_redirect(self) -> bool:
        return self.status_code in (301, 302, 303, 307, 308)

    def iter_bytes(self, chunk_size: int = 65536):
        yield self._body


class _FakeClient:
    def __init__(self, responses: list[_FakeStreamResp], recorded: list[dict[str, Any]], **kw: Any):
        self._responses = responses
        self._recorded = recorded
        self.init_kwargs = kw

    def __enter__(self) -> "_FakeClient":
        return self

    def __exit__(self, *args: object) -> None:
        return None

    @contextmanager
    def stream(self, method: str, url: str, **kwargs: Any):
        self._recorded.append(
            {"method": method, "url": url, "kwargs": kwargs, "init": self.init_kwargs}
        )
        yield self._responses.pop(0)


def test_dns_rebinding_uses_pinned_ip_and_preserves_host_sni_tls(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    dns_calls = 0

    def _rebinding_dns(host: str, port: Any, *args: Any, **kwargs: Any) -> list[Any]:
        nonlocal dns_calls
        dns_calls += 1
        ip = "93.184.216.34" if dns_calls == 1 else "127.0.0.1"
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 0))]

    monkeypatch.setattr(socket, "getaddrinfo", _rebinding_dns)
    recorded: list[dict[str, Any]] = []
    monkeypatch.setattr(
        httpx,
        "Client",
        lambda **kw: _FakeClient([_FakeStreamResp(200, b'{"ok":true}')], recorded, **kw),
    )

    resp = safe_get("https://api.osv.dev/v1/vulns/1", allowed_hosts={"api.osv.dev"})
    assert resp.status_code == 200
    assert dns_calls == 1
    assert len(recorded) == 1
    assert recorded[0]["url"].startswith("https://93.184.216.34/")
    assert recorded[0]["kwargs"]["headers"]["Host"] == "api.osv.dev"
    assert recorded[0]["kwargs"]["extensions"]["sni_hostname"] == "api.osv.dev"
    assert recorded[0]["init"].get("verify", True) is True

    # Also verify safe_post pins IP
    dns_calls = 0
    recorded.clear()
    monkeypatch.setattr(
        httpx,
        "Client",
        lambda **kw: _FakeClient([_FakeStreamResp(200, b'{"vulns":[]}')], recorded, **kw),
    )
    post_resp = safe_post(
        "https://api.osv.dev/v1/query",
        allowed_hosts={"api.osv.dev"},
        json_body={"package": {"name": "fastapi"}},
    )
    assert post_resp.status_code == 200
    assert recorded[0]["url"].startswith("https://93.184.216.34/")


def test_redirect_ssrf_and_max_hops(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, *a, **kw: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))
        ],
    )
    recorded: list[dict[str, Any]] = []

    # 3 valid redirects succeed; 4th fails
    three_hops = [
        _FakeStreamResp(302, b"", {"location": "https://api.osv.dev/h1"}),
        _FakeStreamResp(302, b"", {"location": "https://api.osv.dev/h2"}),
        _FakeStreamResp(302, b"", {"location": "https://api.osv.dev/h3"}),
        _FakeStreamResp(200, b"done"),
    ]
    monkeypatch.setattr(httpx, "Client", lambda **kw: _FakeClient(three_hops, recorded, **kw))
    assert safe_get("https://api.osv.dev/start", allowed_hosts={"api.osv.dev"}).status_code == 200

    four_hops = [
        _FakeStreamResp(302, b"", {"location": f"https://api.osv.dev/h{i}"}) for i in range(5)
    ]
    monkeypatch.setattr(httpx, "Client", lambda **kw: _FakeClient(four_hops, recorded, **kw))
    with pytest.raises(SSRFError, match="maximum redirect"):
        safe_get("https://api.osv.dev/start", allowed_hosts={"api.osv.dev"})

    # Redirect to non-allowlisted host rejected
    bad_host = [_FakeStreamResp(302, b"", {"location": "https://evil.example/steal"})]
    monkeypatch.setattr(httpx, "Client", lambda **kw: _FakeClient(bad_host, recorded, **kw))
    with pytest.raises(SSRFError):
        safe_get("https://api.osv.dev/start", allowed_hosts={"api.osv.dev"})

    # Redirect to private IP rejected
    bad_ip = [_FakeStreamResp(302, b"", {"location": "http://169.254.169.254/latest"})]
    monkeypatch.setattr(httpx, "Client", lambda **kw: _FakeClient(bad_ip, recorded, **kw))
    with pytest.raises(SSRFError):
        safe_get("https://api.osv.dev/start", allowed_hosts={"api.osv.dev"})


@pytest.mark.parametrize(
    "bad_ip",
    [
        "127.0.0.1",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.1",
        "169.254.169.254",
        "224.0.0.1",
        "240.0.0.1",
        "::1",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
    ],
)
def test_prohibited_ip_addresses_rejected(bad_ip: str) -> None:
    with pytest.raises(SSRFError):
        validate_ip_address(bad_ip)


def test_dns_failures_and_mixed_answers_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    def _fail_dns(*args: Any, **kwargs: Any) -> list[Any]:
        raise socket.gaierror("DNS failed")

    monkeypatch.setattr(socket, "getaddrinfo", _fail_dns)
    with pytest.raises(SSRFError):
        validate_outbound_url("https://api.osv.dev/v1", allowed_hosts={"api.osv.dev"})

    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **kw: [])
    with pytest.raises(SSRFError):
        validate_outbound_url("https://api.osv.dev/v1", allowed_hosts={"api.osv.dev"})

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *a, **kw: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.1", 0)),
        ],
    )
    with pytest.raises(SSRFError):
        validate_outbound_url("https://api.osv.dev/v1", allowed_hosts={"api.osv.dev"})
    _ = http_client_mod.MAX_REDIRECTS


@pytest.mark.parametrize(
    "cgnat_ip",
    [
        "100.64.0.0",
        "100.64.0.1",
        "100.100.0.1",
        "100.127.255.254",
        "100.127.255.255",
        "::ffff:100.64.0.1",
    ],
)
def test_cgnat_addresses_and_dns_rejected(
    cgnat_ip: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    with pytest.raises(SSRFError):
        validate_ip_address(cgnat_ip)

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *a, **kw: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0)),
            (
                socket.AF_INET6 if ":" in cgnat_ip else socket.AF_INET,
                socket.SOCK_STREAM,
                6,
                "",
                (cgnat_ip, 0),
            ),
        ],
    )
    with pytest.raises(SSRFError):
        validate_outbound_url("https://api.osv.dev/v1", allowed_hosts={"api.osv.dev"})


@pytest.mark.parametrize("alt_host", ["2130706433", "0177.0.0.1", "0x7f000001", "127.1"])
def test_alternate_ipv4_representations_rejected(
    alt_host: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *a, **kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0))],
    )
    recorded: list[dict[str, Any]] = []
    monkeypatch.setattr(httpx, "Client", lambda **kw: _FakeClient([], recorded, **kw))
    with pytest.raises(SSRFError):
        validate_outbound_url(f"https://{alt_host}/latest", allowed_hosts={alt_host})
    with pytest.raises(SSRFError):
        safe_get(f"https://{alt_host}/latest", allowed_hosts={alt_host})
    assert recorded == []
