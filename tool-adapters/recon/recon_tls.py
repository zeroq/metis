#!/usr/bin/env python3
"""TLS certificate and protocol metadata adapter for METIS recon (tls.inspect)."""

from __future__ import annotations

import argparse
import ipaddress
import sys
from urllib.parse import urlparse

from recon_common import emit_json, tls_peer_metadata


def _target_host_port(raw: str, default_port: int) -> tuple[str, int]:
    target = raw.strip()
    port = default_port
    if "://" in target:
        parsed = urlparse(target)
        host = parsed.hostname or ""
        if parsed.port:
            port = parsed.port
    elif target.startswith("["):
        host = target[1:].split("]", 1)[0]
        rest = target.split("]", 1)[1] if "]" in target else ""
        if rest.startswith(":") and rest[1:].isdigit():
            port = int(rest[1:])
    elif target.count(":") == 1:
        host, _, port_text = target.partition(":")
        if port_text.isdigit():
            port = int(port_text)
    else:
        host = target
    host = host.strip().lower().rstrip(".")
    if host.startswith("-") or not host:
        raise ValueError("invalid target")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if not all(
            label and len(label) <= 63
            for label in host.split(".")
        ):
            raise ValueError("invalid hostname")
    if not 1 <= int(port) <= 65535:
        raise ValueError("invalid port")
    return host, int(port)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="recon-tls")
    parser.add_argument("--json", action="store_true", required=True)
    parser.add_argument("--port", type=int, default=443)
    parser.add_argument("targets", nargs="+")
    args = parser.parse_args(argv)

    default_port = max(1, min(int(args.port), 65535))
    records: list[dict] = []
    errors: list[str] = []
    for raw_target in args.targets:
        try:
            host, port = _target_host_port(raw_target, default_port)
            record = tls_peer_metadata(host, port, timeout=8.0)
        except (OSError, ValueError) as exc:
            errors.append(f"{raw_target}: {type(exc).__name__}")
            continue
        records.append(record)

    emit_json({"records": records, "errors": errors[:50]})
    if not records and errors:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
