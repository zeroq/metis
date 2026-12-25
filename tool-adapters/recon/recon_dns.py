#!/usr/bin/env python3
"""Bounded DNS record lookup adapter for METIS recon (dns.lookup)."""

from __future__ import annotations

import argparse
import ipaddress
import socket
import sys
from urllib.parse import urlparse

from recon_common import DNS_TYPES, emit_json, query_dns, read_resolvers, resolve_host


def _host_from_target(target: str) -> str:
    raw = target.strip()
    if "://" in raw:
        parsed = urlparse(raw)
        return (parsed.hostname or "").lower().rstrip(".")
    host = raw.split("/", 1)[0]
    if host.startswith("["):
        host = host[1:].split("]", 1)[0]
    elif host.count(":") == 1:
        host = host.split(":", 1)[0]
    return host.lower().rstrip(".")


def _parse_record_types(value: str) -> list[str]:
    seen: list[str] = []
    for item in value.split(","):
        record_type = item.strip().upper()
        if record_type not in DNS_TYPES:
            raise argparse.ArgumentTypeError(f"unsupported record type: {item}")
        if record_type not in seen:
            seen.append(record_type)
    if not seen:
        raise argparse.ArgumentTypeError("at least one record type is required")
    return seen


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="recon-dns")
    parser.add_argument("--json", action="store_true", required=True)
    parser.add_argument(
        "--record-types",
        type=_parse_record_types,
        default=_parse_record_types("A,AAAA,CNAME,MX,NS,TXT,SOA,SRV"),
    )
    parser.add_argument("--max-records", type=int, default=100)
    parser.add_argument("targets", nargs="+")
    args = parser.parse_args(argv)

    max_records = max(1, min(int(args.max_records), 500))
    resolvers = read_resolvers()
    records: list[dict[str, str]] = []
    seen: set[tuple[str, str, str]] = set()
    errors: list[str] = []

    def add(name: str, record_type: str, value: str) -> bool:
        key = (name, record_type, value)
        if key in seen:
            return True
        if len(records) >= max_records:
            return False
        seen.add(key)
        records.append({"name": name, "type": record_type, "value": value})
        return True

    for raw_target in args.targets:
        host = _host_from_target(raw_target)
        if not host or host.startswith("-"):
            errors.append("invalid target")
            continue
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            ip = None
        for record_type in args.record_types:
            if len(records) >= max_records:
                break
            if ip is not None:
                matches_family = (record_type == "A" and ip.version == 4) or (
                    record_type == "AAAA" and ip.version == 6
                )
                if matches_family and not add(host, record_type, str(ip)):
                    break
                continue
            try:
                if record_type == "A":
                    values = resolve_host(host, socket.AF_INET)
                elif record_type == "AAAA":
                    values = resolve_host(host, socket.AF_INET6)
                else:
                    if not resolvers:
                        raise OSError("no DNS resolver configured")
                    values = query_dns(resolvers, host, record_type)
            except (OSError, ValueError) as exc:
                values = []
                if record_type in ("A", "AAAA") and resolvers:
                    # /etc/hosts may not cover the family; try the configured
                    # resolver directly before reporting a limitation.
                    try:
                        values = query_dns(resolvers, host, record_type)
                    except (OSError, ValueError) as inner:
                        errors.append(f"{host} {record_type}: {type(inner).__name__}")
                        continue
                else:
                    errors.append(f"{host} {record_type}: {type(exc).__name__}")
                    continue
            for value in values:
                if not add(host, record_type, str(value)):
                    break
            if len(records) >= max_records:
                break

    emit_json({"records": records, "errors": errors[:50]})
    if not records and errors:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
