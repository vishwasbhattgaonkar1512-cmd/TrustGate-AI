"""SSRF-protected outbound HTTP client with redirect revalidation."""

from urllib.parse import urljoin, urlsplit, urlunsplit

import httpx

from trustgate.security.url_guard import SSRFError, validate_outbound_url

MAX_REDIRECTS = 3


def _build_pinned_url(original_url: str, resolved_ip: str) -> str:
    """Rewrite URL netloc to the validated IP to prevent DNS rebinding."""
    parts = urlsplit(original_url)
    host_part = f"[{resolved_ip}]" if ":" in resolved_ip else resolved_ip
    netloc = f"{host_part}:{parts.port}" if parts.port else host_part
    return urlunsplit((parts.scheme, netloc, parts.path, parts.query, ""))


def safe_get(
    url: str,
    *,
    allowed_hosts: frozenset[str],
    timeout_seconds: float = 10.0,
    transport: httpx.BaseTransport | None = None,
) -> httpx.Response:
    """Perform an SSRF-validated GET with manual redirect revalidation (max 3)."""
    current_url = url
    with httpx.Client(
        timeout=timeout_seconds,
        follow_redirects=False,
        transport=transport,
    ) as client:
        for _ in range(MAX_REDIRECTS + 1):
            target = validate_outbound_url(current_url, allowed_hosts=allowed_hosts)
            pinned_url = _build_pinned_url(target.url, target.resolved_ip)
            response = client.get(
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
