#!/usr/bin/env python3
"""Bounded subdomain discovery from bundled approved wordlists (subdomain.discover)."""

from __future__ import annotations

import argparse
import ipaddress
import re
import socket
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import urlparse

from recon_common import emit_json

_WORDLIST_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
_HOST_RE = re.compile(r"^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$")


def _base_host(target: str) -> str:
    raw = target.strip()
    if "://" in raw:
        host = (urlparse(raw).hostname or "").lower().rstrip(".")
    else:
        host = raw.split("/", 1)[0].lower().rstrip(".")
        if host.startswith("["):
            host = host[1:].split("]", 1)[0]
        elif host.count(":") == 1:
            host = host.split(":", 1)[0]
    if not host or host.startswith("-") or not _HOST_RE.fullmatch(host):
        return ""
    try:
        ipaddress.ip_address(host)
        return ""
    except ValueError:
        return host


def _load_wordlist(name: str) -> list[str]:
    if not _WORDLIST_NAME_RE.fullmatch(name):
        raise ValueError(f"invalid wordlist name: {name}")
    path = Path(__file__).resolve().parent / "wordlists" / f"{name}.txt"
    if not path.is_file():
        raise ValueError(f"unknown bundled wordlist: {name}")
    words: list[str] = []
    seen: set[str] = set()
    with path.open(encoding="utf-8") as handle:
        for line in handle:
            word = line.strip().lower()
            if not word or word.startswith("#"):
                continue
            if not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", word):
                continue
            if word not in seen:
                seen.add(word)
                words.append(word)
    return words


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="recon-subdomains")
    parser.add_argument("--json", action="store_true", required=True)
    parser.add_argument("--wordlist", default="default")
    parser.add_argument("--max-candidates", type=int, default=100)
    parser.add_argument("--concurrency", type=int, default=4)
    parser.add_argument("--rate-limit", type=int, default=20)
    parser.add_argument("targets", nargs="+")
    args = parser.parse_args(argv)

    try:
        words = _load_wordlist(args.wordlist)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    if not words:
        print("wordlist has no usable entries", file=sys.stderr)
        return 2

    bases = []
    for target in args.targets:
        base = _base_host(target)
        if base and base not in bases:
            bases.append(base)
    if not bases:
        print("no domain targets to expand", file=sys.stderr)
        return 2

    max_candidates = max(1, min(int(args.max_candidates), 500))
    concurrency = max(1, min(int(args.concurrency), 10))
    rate_limit = max(1, min(int(args.rate_limit), 100))
    interval = 60.0 / rate_limit

    candidates: list[str] = []
    seen_candidates: set[str] = set()
    for base in bases:
        for word in words:
            if len(candidates) >= max_candidates:
                break
            candidate = f"{word}.{base}"
            if candidate not in seen_candidates:
                seen_candidates.add(candidate)
                candidates.append(candidate)
        if len(candidates) >= max_candidates:
            break

    lock = threading.Lock()
    next_slot = [0.0]

    def resolve(candidate: str) -> dict | None:
        with lock:
            now = time.monotonic()
            slot = max(now, next_slot[0])
            next_slot[0] = slot + interval
        delay = slot - time.monotonic()
        if delay > 0:
            time.sleep(delay)
        try:
            infos = socket.getaddrinfo(
                candidate, None, type=socket.SOCK_STREAM
            )
        except OSError:
            return None
        addresses: list[str] = []
        for info in infos:
            address = info[4][0].split("%", 1)[0]
            if address not in addresses:
                addresses.append(address)
        if not addresses:
            return None
        return {"host": candidate, "source": f"approved-wordlist:{args.wordlist}"}

    results: list[dict] = []
    with ThreadPoolExecutor(max_workers=concurrency) as pool:
        for result in pool.map(resolve, candidates):
            if result is not None:
                results.append(result)

    results.sort(key=lambda item: item["host"])
    emit_json({"subdomains": results, "candidate_count": len(candidates)})
    return 0


if __name__ == "__main__":
    sys.exit(main())
