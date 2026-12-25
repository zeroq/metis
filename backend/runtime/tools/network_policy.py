"""Authoritative runtime network-target safety checks for tool execution.

Scope rules define the engagement boundary; these checks additionally reject
always-dangerous address literals (loopback, link-local, cloud metadata,
multicast, unspecified) that a broad CIDR scope must not expose. Hostname DNS
preflight/egress enforcement remains part of #49; this module is shared by the
executor and recon output normalizer so target/redirect checks stay aligned.
"""

from __future__ import annotations

import ipaddress
from urllib.parse import urlparse

_METADATA_IPS = frozenset(
    {
        ipaddress.ip_address("169.254.169.254"),
        ipaddress.ip_address("fd00:ec2::254"),
        ipaddress.ip_address("100.100.100.200"),
    }
)
_METADATA_HOSTNAMES = frozenset(
    {
        "metadata",
        "metadata.google.internal",
        "metadata.goog",
        "instance-data",
    }
)


def extract_target_host(target: str) -> str:
    """Return a normalized hostname/IP from a URL, host:port, or bare target."""
    raw = str(target or "").strip()
    if not raw:
        return ""
    if "://" in raw:
        try:
            return (urlparse(raw).hostname or "").lower().rstrip(".")
        except ValueError:
            return ""
    host = raw.split("/", 1)[0]
    if host.startswith("["):
        host = host[1:].split("]", 1)[0]
    else:
        try:
            ipaddress.ip_address(host)
        except ValueError:
            host = host.split(":", 1)[0]
    return host.lower().rstrip(".")


def safety_block_reason(target: str) -> str | None:
    """Return a deterministic reason when a target literal is always unsafe."""
    host = extract_target_host(target)
    if not host:
        return None
    if host in _METADATA_HOSTNAMES:
        return "cloud metadata hostname"
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return None
    if ip in _METADATA_IPS or ip.is_link_local:
        return "link-local or cloud metadata address"
    if ip.is_loopback:
        return "loopback address"
    if ip.is_multicast:
        return "multicast address"
    if ip.is_unspecified:
        return "unspecified address"
    return None
