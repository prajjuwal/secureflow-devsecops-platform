"""Outbound connector URL validation that fails closed without resolving arbitrary hosts."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlparse


class UnsafeOutboundUrl(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class OutboundTargetPolicy:
    allowed_hosts: frozenset[str]
    allowed_ports: frozenset[int] = frozenset({443})
    allow_http: bool = False


HOST_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def validate_allowlist_host(host: str) -> str:
    """Normalize an approved DNS host; URLs, wildcards, IPs, and userinfo are rejected."""

    normalized = host.lower().rstrip(".")
    if not normalized or any(character in normalized for character in ":/@?#\\"):
        raise UnsafeOutboundUrl(
            "allowlist entries must be DNS hostnames without a scheme, port, or path"
        )
    try:
        ipaddress.ip_address(normalized)
    except ValueError:
        pass
    else:
        raise UnsafeOutboundUrl("literal IP addresses cannot be connector allowlist entries")
    labels = normalized.split(".")
    if len(labels) < 2 or any(not HOST_LABEL.fullmatch(label) for label in labels):
        raise UnsafeOutboundUrl("allowlist entry is not a valid multi-label DNS hostname")
    return normalized


def validate_outbound_url(url: str, policy: OutboundTargetPolicy) -> str:
    parsed = urlparse(url)
    if parsed.scheme not in ({"https", "http"} if policy.allow_http else {"https"}):
        raise UnsafeOutboundUrl("only configured HTTP(S) schemes are allowed")
    if not parsed.hostname or parsed.username or parsed.password:
        raise UnsafeOutboundUrl("URL must contain a host and no userinfo")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    if port not in policy.allowed_ports:
        raise UnsafeOutboundUrl("destination port is not allowed")
    host = parsed.hostname.lower().rstrip(".")
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = None
    if address is not None:
        if (
            address.is_private
            or address.is_loopback
            or address.is_link_local
            or address.is_reserved
        ):
            raise UnsafeOutboundUrl(
                "private, loopback, link-local, and reserved targets are forbidden"
            )
        raise UnsafeOutboundUrl("literal IP destinations require an explicit dedicated policy")
    if host not in policy.allowed_hosts:
        raise UnsafeOutboundUrl("hostname is not in the connector allowlist")
    return url
