"""Tests for Phase 6 SSRF guard, outbound HTTP client, and ZIP archive validation."""

import io
import stat
import zipfile

import httpx
import pytest

from trustgate.adapters.http_client import safe_get
from trustgate.security.url_guard import SSRFError, validate_ip_address, validate_outbound_url
from trustgate.security.validation import ArchiveValidationError, validate_zip_archive


def _make_zip(entries: list[tuple[str, bytes, int]]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, content, ext_attr in entries:
            zi = zipfile.ZipInfo(name)
            zi.filename = name
            zi.external_attr = ext_attr
            zf.writestr(zi, content)
    return buf.getvalue()


@pytest.mark.parametrize(
    "bad_ip",
    ["127.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.1.1", "169.254.169.254", "::1", "fe80::1"],
)
def test_ssrf_rejects_non_public_and_metadata_ips(bad_ip: str) -> None:
    with pytest.raises(SSRFError):
        validate_ip_address(bad_ip)


def test_ssrf_allowlist_and_redirect_to_private_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(SSRFError, match="allowlist"):
        validate_outbound_url(
            "https://evil.example.com/pkg",
            allowed_hosts=frozenset({"pypi.org"}),
        )

    def fake_getaddrinfo(host: str, port: int, **kwargs: object):
        if host == "pypi.org":
            return [(2, 1, 6, "", ("151.101.0.223", port))]
        return [(2, 1, 6, "", ("127.0.0.1", port))]

    monkeypatch.setattr("socket.getaddrinfo", fake_getaddrinfo)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"Location": "https://internal.corp/secret"})

    with pytest.raises(SSRFError, match="allowlist"):
        safe_get(
            "https://pypi.org/simple/fastapi/",
            allowed_hosts=frozenset({"pypi.org"}),
            transport=httpx.MockTransport(handler),
        )


@pytest.mark.parametrize(
    "bad_name",
    [
        "/etc/passwd",
        "../evil.txt",
        "//server/share/x",
        "C:\\Windows\\System32\\cmd.exe",
        "foo/../../bar.txt",
    ],
)
def test_zip_rejects_malicious_paths(bad_name: str) -> None:
    with pytest.raises(ArchiveValidationError):
        validate_zip_archive(_make_zip([(bad_name, b"x", 0)]))


def test_zip_rejects_backslash_entry() -> None:
    from trustgate.security.validation import _normalize_zip_entry

    with pytest.raises(ArchiveValidationError, match="backslash"):
        _normalize_zip_entry("a\\b.txt")


def test_zip_archive_validation() -> None:
    valid_zip = _make_zip([("src/main.py", b"print('ok')\n", 0o100644 << 16)])
    res = validate_zip_archive(valid_zip)
    assert res.file_count == 1
    assert res.entries == ("src/main.py",)

    symlink_zip = _make_zip([("link", b"/etc/passwd", stat.S_IFLNK << 16)])
    with pytest.raises(ArchiveValidationError, match="Symlinks"):
        validate_zip_archive(symlink_zip)

    dup_zip = _make_zip([("a/b.txt", b"1", 0), ("a/./b.txt", b"2", 0)])
    with pytest.raises(ArchiveValidationError, match="Duplicate"):
        validate_zip_archive(dup_zip)

    with pytest.raises(ArchiveValidationError, match="Malformed"):
        validate_zip_archive(b"not-a-zip")
