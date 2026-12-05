from __future__ import annotations

import ipaddress
import re
import socket
from urllib.parse import urljoin, urlsplit

CGNAT_NETWORK = ipaddress.IPv4Network("100.64.0.0/10")

CLOUD_METADATA_HOSTS = {
    "169.254.169.254",
    "metadata.google.internal",
    "metadata.goog",
    "metadata.azure.com",
    "100.100.100.200",
    "fd00:ec2::254",
}

BLOCKED_LOCAL_SUFFIXES = (
    ".localhost",
    ".local",
    ".internal",
    ".arpa",
    ".localdomain",
)


class SsrfProtectionError(ValueError):
    """Raised when a URL targets a forbidden scheme, private/metadata network, or rebinding DNS record."""


def parse_ip_literal(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Parse standard, IPv4-mapped IPv6, and integer/hex/octal obfuscated IP literals."""
    cleaned = host.strip("[]")
    try:
        ip_obj = ipaddress.ip_address(cleaned)
        if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
            return ip_obj.ipv4_mapped
        return ip_obj
    except ValueError:
        pass

    if re.fullmatch(r"\d+", cleaned):
        num = int(cleaned)
        if 0 <= num <= 0xFFFFFFFF:
            return ipaddress.IPv4Address(num)

    if re.fullmatch(r"0x[0-9a-fA-F]+", cleaned):
        num = int(cleaned, 16)
        if 0 <= num <= 0xFFFFFFFF:
            return ipaddress.IPv4Address(num)

    parts = cleaned.split(".")
    if len(parts) == 4 and all(re.fullmatch(r"(0x[0-9a-fA-F]+|0[0-7]*|[1-9]\d*|0)", p) for p in parts):
        try:
            octets = [int(p, 0) for p in parts]
            if all(0 <= o <= 255 for o in octets):
                return ipaddress.IPv4Address(bytes(octets))
        except ValueError:
            return None

    return None


def is_forbidden_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True if IP is private, loopback, link-local, metadata, multicast, reserved, or CGNAT."""
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped

    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    ):
        return True

    if isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in CGNAT_NETWORK:
        return True

    return False


def is_forbidden_hostname(host: str) -> bool:
    """Return True if hostname targets localhost, internal suffixes, or cloud metadata endpoints."""
    lowered = host.rstrip(".").lower()
    if lowered in CLOUD_METADATA_HOSTS or lowered == "localhost":
        return True
    return any(lowered.endswith(suffix) for suffix in BLOCKED_LOCAL_SUFFIXES)


def validate_dns_public_resolution(host: str) -> list[str]:
    """
    Resolve DNS for a hostname and verify NO resolved IP points to private, loopback,
    link-local, metadata, or reserved ranges (protects against DNS rebinding).

    Returns list of public IP strings if resolved; returns empty list if domain does not exist
    so phishing/typosquatted unregistered domains can still be analyzed lexically offline.
    """
    ip_literal = parse_ip_literal(host)
    if ip_literal is not None:
        if is_forbidden_ip(ip_literal):
            raise SsrfProtectionError(
                "Private, loopback, link-local, or cloud metadata IP addresses are blocked for security."
            )
        return [str(ip_literal)]

    if is_forbidden_hostname(host):
        raise SsrfProtectionError(
            "Localhost, internal network names, and cloud metadata endpoints are blocked for security."
        )

    try:
        addr_infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror:
        # Unresolvable or offline domain: safe to inspect lexically without connecting.
        return []
    except Exception:
        return []

    resolved_public: list[str] = []
    for info in addr_infos:
        sockaddr = info[4]
        if not sockaddr:
            continue
        raw_ip = sockaddr[0].split("%")[0]
        ip_obj = parse_ip_literal(raw_ip)
        if ip_obj is None:
            continue
        if is_forbidden_ip(ip_obj):
            raise SsrfProtectionError(
                "This domain resolves to a private, loopback, link-local, or metadata IP address and was blocked."
            )
        if str(ip_obj) not in resolved_public:
            resolved_public.append(str(ip_obj))

    return resolved_public


def assert_safe_url_target(url: str, *, check_dns: bool = True) -> tuple[str, list[str]]:
    """
    Validate scheme (HTTP/HTTPS only), host, IP, and DNS public resolution.
    Returns (normalized_host, pinned_public_ips).
    """
    parsed = urlsplit(url.strip())
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise SsrfProtectionError("Only HTTP and HTTPS web URLs are permitted.")
    if not parsed.hostname:
        raise SsrfProtectionError("URL must contain a valid hostname.")

    host = parsed.hostname.rstrip(".").lower()
    ip_literal = parse_ip_literal(host)
    if ip_literal is not None:
        if is_forbidden_ip(ip_literal):
            raise SsrfProtectionError(
                "Private, loopback, link-local, or cloud metadata IP addresses are blocked for security."
            )
        return host, [str(ip_literal)]

    if is_forbidden_hostname(host):
        raise SsrfProtectionError(
            "Localhost, internal network names, and cloud metadata endpoints are blocked for security."
        )

    pinned_ips = validate_dns_public_resolution(host) if check_dns else []
    return host, pinned_ips


def validate_redirect_destination(current_url: str, location_header: str, *, check_dns: bool = True) -> str:
    """
    Resolve and validate an HTTP redirect Location target against SSRF and DNS rebinding.
    Raises SsrfProtectionError if the redirect target is unsafe.
    """
    resolved_target = urljoin(current_url, location_header.strip())
    assert_safe_url_target(resolved_target, check_dns=check_dns)
    return resolved_target
