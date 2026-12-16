"""SSRF-protected outbound HTTP client with streaming size limits and redirect revalidation."""

from typing import Any
from urllib.parse import urljoin, urlsplit, urlunsplit

import httpx

from trustgate.security.url_guard import SSRFError, validate_outbound_url

MAX_REDIRECTS = 3
MAX_RESPONSE_BYTES = 5_242_880  # 5 MiB


def _build_pinned_url(original_url: str, resolved_ip: str) -> str:
    """Rewrite URL netloc to the validated IP to prevent DNS rebinding."""
    parts = urlsplit(original_url)
    host_part = f"[{resolved_ip}]" if ":" in resolved_ip else resolved_ip
    netloc = f"{host_part}:{parts.port}" if parts.port else host_part
    return urlunsplit((parts.scheme, netloc, parts.path, parts.query, ""))


def _bounded_request(
    client: httpx.Client,
    method: str,
    pinned_url: str,
    *,
    headers: dict[str, str],
    extensions: dict[str, Any],
    json_body: dict[str, object] | None = None,
) -> httpx.Response:
    """Stream response and enforce MAX_RESPONSE_BYTES during reading."""
    kwargs: dict[str, Any] = {"headers": headers, "extensions": extensions}
    if json_body is not None:
        kwargs["json"] = json_body

    with client.stream(method, pinned_url, **kwargs) as stream_resp:
        if stream_resp.is_redirect:
            return httpx.Response(
                status_code=stream_resp.status_code,
                headers=stream_resp.headers,
                request=stream_resp.request,
            )

        cl_header = stream_resp.headers.get("content-length")
        if cl_header is not None:
            try:
                if int(cl_header) > MAX_RESPONSE_BYTES:
                    raise SSRFError("Response Content-Length exceeds maximum allowed size.")
            except ValueError:
                pass

        chunks: list[bytes] = []
        total_bytes = 0
        for chunk in stream_resp.iter_bytes():
            total_bytes += len(chunk)
            if total_bytes > MAX_RESPONSE_BYTES:
                raise SSRFError("Response exceeds maximum allowed size.")
            chunks.append(chunk)

        headers = stream_resp.headers.copy()
        for h in ("content-encoding", "content-length", "transfer-encoding"):
            headers.pop(h, None)

        return httpx.Response(
            status_code=stream_resp.status_code,
            headers=headers,
            content=b"".join(chunks),
            request=stream_resp.request,
        )


def safe_get(
    url: str,
    *,
    allowed_hosts: frozenset[str],
    timeout_seconds: float = 10.0,
    transport: httpx.BaseTransport | None = None,
) -> httpx.Response:
    """Perform an SSRF-validated GET with bounded reading and redirect revalidation."""
    current_url = url
    with httpx.Client(
        timeout=timeout_seconds,
        follow_redirects=False,
        transport=transport,
    ) as client:
        for _ in range(MAX_REDIRECTS + 1):
            target = validate_outbound_url(current_url, allowed_hosts=allowed_hosts)
            pinned_url = _build_pinned_url(target.url, target.resolved_ip)
            response = _bounded_request(
                client,
                "GET",
                pinned_url,
                headers={"Host": target.hostname},
                extensions={"sni_hostname": target.hostname},
            )
            if response.is_redirect:
                location = response.headers.get("location")
                if not location:
                    raise SSRFError("Redirect response missing Location header.")
                current_url = urljoin(current_url, location)
                continue
            return response
    raise SSRFError(f"Exceeded maximum redirect limit of {MAX_REDIRECTS}.")


def safe_post(
    url: str,
    *,
    json_body: dict[str, object],
    allowed_hosts: frozenset[str],
    timeout_seconds: float = 10.0,
    transport: httpx.BaseTransport | None = None,
) -> httpx.Response:
    """Perform an SSRF-validated POST with bounded reading and no redirects."""
    target = validate_outbound_url(url, allowed_hosts=allowed_hosts)
    pinned_url = _build_pinned_url(target.url, target.resolved_ip)
    with httpx.Client(
        timeout=timeout_seconds,
        follow_redirects=False,
        transport=transport,
    ) as client:
        response = _bounded_request(
            client,
            "POST",
            pinned_url,
            headers={"Host": target.hostname},
            extensions={"sni_hostname": target.hostname},
            json_body=json_body,
        )
        if response.is_redirect:
            raise SSRFError("POST redirects are forbidden.")
        return response
