"""SSRF guard: upstream host allowlisting, IP validation, and DNS-rebinding defense."""

import ipaddress
import socket
from dataclasses import dataclass
from urllib.parse import urlsplit

_METADATA_IPS = frozenset({"169.254.169.254", "fd00:ec2::254"})


class SSRFError(ValueError):
    """Raised when an outbound URL violates SSRF or allowlist policy."""


@dataclass(frozen=True)
class ValidatedTarget:
    """Validated URL paired with its resolved public IP address."""

    url: str
    scheme: str
    hostname: str
    port: int
    resolved_ip: str


_CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")


def validate_ip_address(raw_ip: str) -> str:
    """Reject loopback, private, link-local, multicast, reserved, CGNAT, and metadata IPs."""
    if raw_ip in _METADATA_IPS:
        raise SSRFError("Target IP is a forbidden cloud metadata address.")
    try:
        ip_obj = ipaddress.ip_address(raw_ip)
    except ValueError as exc:
        raise SSRFError("Invalid IP address.") from exc
    # Unwrap IPv4-mapped IPv6 addresses so CGNAT/private checks apply uniformly.
    check_ip = getattr(ip_obj, "ipv4_mapped", None) or ip_obj
    # Explicitly block RFC 6598 CGNAT shared address space (100.64.0.0/10).
    if isinstance(check_ip, ipaddress.IPv4Address) and check_ip in _CGNAT_NETWORK:
        raise SSRFError("Target IP is in the forbidden CGNAT shared address range.")
    if (
        check_ip.is_private
        or check_ip.is_loopback
        or check_ip.is_link_local
        or check_ip.is_multicast
        or check_ip.is_reserved
        or check_ip.is_unspecified
    ):
        raise SSRFError("Target IP is in a forbidden non-public range.")
    return str(ip_obj)


def validate_outbound_url(
    url: str,
    *,
    allowed_hosts: frozenset[str],
    allow_http: bool = False,
) -> ValidatedTarget:
    """Validate scheme, host allowlist, and resolved public IP for an outbound URL."""
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    allowed_schemes = {"https", "http"} if allow_http else {"https"}
    if scheme not in allowed_schemes:
        raise SSRFError(f"Unsupported URL scheme '{scheme}'.")
    if parts.username or parts.password:
        raise SSRFError("URLs with embedded credentials are forbidden.")
    if not parts.hostname:
        raise SSRFError("URL must include a hostname.")

    hostname = parts.hostname.lower()
    if hostname not in {h.lower() for h in allowed_hosts}:
        raise SSRFError(f"Host '{hostname}' is not in the upstream allowlist.")

    port = parts.port or (443 if scheme == "https" else 80)

    try:
        addr_info = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise SSRFError(f"Failed to resolve host '{hostname}'.") from exc
    if not addr_info:
        raise SSRFError(f"No addresses resolved for host '{hostname}'.")

    validated_ips = [validate_ip_address(info[4][0].split("%")[0]) for info in addr_info]
    return ValidatedTarget(
        url=url,
        scheme=scheme,
        hostname=hostname,
        port=port,
        resolved_ip=validated_ips[0],
    )
