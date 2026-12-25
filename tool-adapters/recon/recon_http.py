#!/usr/bin/env python3
"""Bounded HTTP surface adapter for METIS recon (http.surface)."""

from __future__ import annotations

import argparse
import http.client
import re
import ssl
import sys
import time
from urllib.parse import urljoin, urlparse

from recon_common import emit_json, tls_peer_metadata

USER_AGENT = "metis-recon/1.0"
SAFE_PATHS = ("/robots.txt", "/sitemap.xml", "/.well-known/security.txt")
MAX_BODY = 65536
_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
_GENERATOR_RE = re.compile(
    r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)["\']',
    re.IGNORECASE,
)


def _normalize_url(raw: str) -> str:
    target = raw.strip()
    if not target or target.startswith("-"):
        raise ValueError("invalid target")
    if "://" not in target:
        target = f"http://{target}"
    parsed = urlparse(target)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("target must be an http(s) URL or host")
    return target


def _fetch(url: str, timeout: float) -> dict:
    parsed = urlparse(url)
    path = parsed.path or "/"
    if parsed.query:
        path += f"?{parsed.query}"
    host = parsed.hostname or ""
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    if parsed.scheme == "https":
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        conn: http.client.HTTPConnection = http.client.HTTPSConnection(
            host, port, timeout=timeout, context=context
        )
    else:
        conn = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        conn.request(
            "GET",
            path,
            headers={"User-Agent": USER_AGENT, "Accept": "*/*"},
        )
        response = conn.getresponse()
        body = response.read(MAX_BODY)
        headers: dict[str, str] = {}
        for index, (key, value) in enumerate(response.getheaders()):
            if index >= 50:
                break
            name = key.strip().lower()[:80]
            if name:
                if name in headers:
                    headers[name] = f"{headers[name]}, {value.strip()}"[:400]
                else:
                    headers[name] = value.strip()[:400]
        return {
            "status_code": int(response.status),
            "headers": headers,
            "body": body.decode("utf-8", errors="replace"),
            "body_truncated": len(body) >= MAX_BODY,
        }
    finally:
        conn.close()


def _title_and_technologies(headers: dict[str, str], body: str) -> tuple[str, list[str]]:
    title = ""
    match = _TITLE_RE.search(body)
    if match:
        title = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", "", match.group(1))).strip()[:300]
    technologies: list[str] = []
    for key in ("server", "x-powered-by", "x-generator"):
        value = headers.get(key)
        if value and value not in technologies:
            technologies.append(value[:120])
    generator = _GENERATOR_RE.search(body)
    if generator:
        value = generator.group(1).strip()[:120]
        if value and value not in technologies:
            technologies.append(value)
    return title, technologies[:20]


def _probe_url(url: str, timeout: float, max_redirects: int) -> tuple[dict, str, str]:
    current = url
    redirect_chain: list[str] = []
    response: dict = {}
    for hop in range(max_redirects + 1):
        response = _fetch(current, timeout)
        location = response["headers"].get("location")
        if (
            response["status_code"] in (301, 302, 303, 307, 308)
            and location
            and hop < max_redirects
        ):
            next_url = urljoin(current, location)
            if not next_url.startswith(("http://", "https://")):
                break
            redirect_chain.append(next_url)
            current = next_url
            continue
        break
    return response, current, redirect_chain


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="recon-http")
    parser.add_argument("--json", action="store_true", required=True)
    parser.add_argument("--safe-paths", action="store_true")
    parser.add_argument("--max-redirects", type=int, default=3)
    parser.add_argument("--rate-limit", type=int, default=20)
    parser.add_argument("--timeout", type=int, default=10)
    parser.add_argument("targets", nargs="+")
    args = parser.parse_args(argv)

    max_redirects = max(0, min(int(args.max_redirects), 5))
    rate_limit = max(1, min(int(args.rate_limit), 6000))
    timeout = max(1, min(int(args.timeout), 30))
    interval = 60.0 / rate_limit

    results: list[dict] = []
    errors: list[str] = []
    for raw_target in args.targets:
        try:
            url = _normalize_url(raw_target)
        except ValueError as exc:
            errors.append(f"{raw_target}: {type(exc).__name__}")
            continue
        parsed = urlparse(url)
        next_request = 0.0

        def pace() -> None:
            nonlocal next_request
            delay = next_request - time.monotonic()
            if delay > 0:
                time.sleep(delay)
            next_request = time.monotonic() + interval

        try:
            pace()
            response, final_url, redirect_chain = _probe_url(
                url, float(timeout), max_redirects
            )
            title, technologies = _title_and_technologies(
                response["headers"], response["body"]
            )
            record: dict = {
                "url": url,
                "final_url": final_url,
                "status_code": response["status_code"],
                "title": title,
                "headers": response["headers"],
                "technologies": technologies,
                "redirect_chain": redirect_chain,
            }
            if parsed.scheme == "https":
                tls: dict = {"enabled": True}
                try:
                    tls.update(
                        tls_peer_metadata(
                            parsed.hostname or "",
                            parsed.port or 443,
                            timeout=min(float(timeout), 8.0),
                        )
                    )
                except (OSError, ValueError):
                    pass
                record["tls"] = tls
            if args.safe_paths:
                origin = f"{parsed.scheme}://{parsed.netloc}"
                safe_paths: list[dict] = []
                for path in SAFE_PATHS:
                    pace()
                    try:
                        path_url = urljoin(origin + "/", path.lstrip("/"))
                        path_response = _fetch(path_url, float(timeout))
                    except (OSError, http.client.HTTPException, ValueError):
                        continue
                    status = path_response["status_code"]
                    if status in (404, 410) or status >= 500:
                        continue
                    path_title, _ = _title_and_technologies(
                        path_response["headers"], path_response["body"]
                    )
                    safe_paths.append(
                        {
                            "path": path,
                            "url": path_url,
                            "status_code": status,
                            "title": path_title,
                        }
                    )
                record["safe_paths"] = safe_paths
            results.append(record)
        except (OSError, http.client.HTTPException, ValueError) as exc:
            errors.append(f"{raw_target}: {type(exc).__name__}")

    emit_json({"results": results, "errors": errors[:50]})
    if not results and errors:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
