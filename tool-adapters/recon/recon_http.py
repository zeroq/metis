#!/usr/bin/env python3
"""Bounded HTTP surface adapter for METIS recon (http.surface)."""

from __future__ import annotations

import argparse
import http.client
import re
import ssl
import sys
import time
from html.parser import HTMLParser
from urllib.parse import parse_qsl, urljoin, urlparse

from recon_common import emit_json, tls_peer_metadata

USER_AGENT = "metis-recon/1.1"
SAFE_PATHS = ("/robots.txt", "/sitemap.xml", "/.well-known/security.txt")
MAX_BODY = 65536
_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
_GENERATOR_RE = re.compile(
    r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)["\']',
    re.IGNORECASE,
)
_ROUTE_STRING_RE = re.compile(r"""["'`](/[A-Za-z0-9._~!$&'()*+,;=:@%/?-]{1,200})["'`]""")
_SURFACE_ROUTE_RE = re.compile(r"^/[A-Za-z0-9._~!$&'()*+,;=:@%/?-]{1,200}$")
_MAX_SURFACE_FORMS = 20
_MAX_SURFACE_INPUTS = 40
_MAX_SURFACE_LINKS = 40
_MAX_SURFACE_SCRIPTS = 30
_MAX_SURFACE_ROUTES = 30
_MAX_SURFACE_PARAMS = 30
_MAX_SURFACE_HINTS = 10
_MAX_INLINE_SCRIPT_CHARS = 65536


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


class _SurfaceHTMLParser(HTMLParser):
    """Collect only structural page hints; never capture text or input values."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.forms: list[dict] = []
        self.links: list[str] = []
        self.scripts: list[str] = []
        self.has_password_input = False
        self._current_form: dict | None = None
        self._in_inline_script = False
        self._inline_buffer: list[str] = []
        self._inline_chars = 0
        self.inline_scripts: list[str] = []

    def handle_starttag(self, tag: str, attrs) -> None:
        attributes = {name.lower(): value for name, value in attrs if name}
        if tag == "form":
            if len(self.forms) < _MAX_SURFACE_FORMS:
                self._current_form = {
                    "method": (attributes.get("method") or "GET").strip().upper() or "GET",
                    "action": (attributes.get("action") or "").strip(),
                    "inputs": [],
                }
            else:
                self._current_form = None
        elif tag in ("input", "select", "textarea", "button"):
            input_name = (attributes.get("name") or attributes.get("id") or "").strip()[:80]
            input_type = (attributes.get("type") or tag).strip().lower()[:40]
            if input_type == "password":
                self.has_password_input = True
            if (
                self._current_form is not None
                and input_name
                and len(self._current_form["inputs"]) < _MAX_SURFACE_INPUTS
                and all(item["name"] != input_name for item in self._current_form["inputs"])
            ):
                entry = {"name": input_name}
                if input_type:
                    entry["type"] = input_type
                self._current_form["inputs"].append(entry)
        elif tag in ("a", "area", "link"):
            href = (attributes.get("href") or "").strip()
            if href and len(self.links) < _MAX_SURFACE_LINKS:
                self.links.append(href[:1000])
        elif tag == "script":
            src = (attributes.get("src") or "").strip()
            if src:
                if len(self.scripts) < _MAX_SURFACE_SCRIPTS:
                    self.scripts.append(src[:1000])
            elif self._inline_chars < _MAX_INLINE_SCRIPT_CHARS:
                self._in_inline_script = True
                self._inline_buffer = []

    def handle_data(self, data: str) -> None:
        if self._in_inline_script and self._inline_chars < _MAX_INLINE_SCRIPT_CHARS:
            remaining = _MAX_INLINE_SCRIPT_CHARS - self._inline_chars
            chunk = data[:remaining]
            self._inline_buffer.append(chunk)
            self._inline_chars += len(chunk)

    def handle_endtag(self, tag: str) -> None:
        if tag == "form" and self._current_form is not None:
            form = self._current_form
            self._current_form = None
            cleaned: dict = {"method": form["method"]}
            if form["action"]:
                cleaned["action"] = form["action"]
            if form["inputs"]:
                cleaned["inputs"] = form["inputs"]
            if cleaned not in self.forms:
                self.forms.append(cleaned)
        elif tag == "script" and self._in_inline_script:
            self._in_inline_script = False
            if self._inline_buffer and len(self.inline_scripts) < 10:
                self.inline_scripts.append("".join(self._inline_buffer))
            self._inline_buffer = []


def _same_origin(candidate_url: str, origin: str) -> bool:
    parsed = urlparse(candidate_url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return False
    return parsed.netloc.lower() == origin.lower()


def _resolve_surface_url(raw: str, base_url: str, origin: str) -> str:
    value = (raw or "").strip()
    if not value or value.startswith(("#", "javascript:", "data:", "mailto:", "tel:")):
        return ""
    if value.startswith("//"):
        value = f"{urlparse(base_url).scheme or 'http'}:{value}"
    resolved = urljoin(base_url, value)
    parsed = urlparse(resolved)
    if not _same_origin(resolved, origin):
        return ""
    if parsed.scheme not in ("http", "https"):
        return ""
    return resolved[:1000]


def _extract_surface(
    *,
    requested_url: str,
    final_url: str,
    response: dict,
    redirect_chain: list[str],
    body: str,
) -> dict:
    """Extract bounded page-level recon surface (#66).

    Only parameter names, form structure, same-origin URLs, route strings, and
    coarse auth hints are retained. Input values, cookies, tokens, and bodies
    are never emitted.
    """
    origin = urlparse(final_url).netloc
    parser = _SurfaceHTMLParser()
    parser.feed(body)
    parser.close()

    query_parameters: list[str] = []
    for url in (requested_url, final_url):
        for name, _value in parse_qsl(urlparse(url).query, keep_blank_values=True):
            clean = name.strip()[:120]
            if clean and clean not in query_parameters:
                query_parameters.append(clean)

    forms: list[dict] = []
    for raw_form in parser.forms[:_MAX_SURFACE_FORMS]:
        method = raw_form.get("method") if raw_form.get("method") in (
            "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"
        ) else "GET"
        raw_action = (raw_form.get("action") or "").strip()
        action = _resolve_surface_url(raw_action, final_url, origin)
        if raw_action and not action:
            continue
        inputs = raw_form.get("inputs") or []
        if not action and not inputs:
            continue
        form: dict = {"method": method}
        if action:
            form["action"] = action
        if inputs:
            form["inputs"] = inputs[:_MAX_SURFACE_INPUTS]
        forms.append(form)

    links: list[str] = []
    for raw_link in parser.links:
        resolved = _resolve_surface_url(raw_link, final_url, origin)
        if resolved and resolved not in links:
            links.append(resolved)
        if len(links) >= _MAX_SURFACE_LINKS:
            break
    scripts: list[str] = []
    for raw_script in parser.scripts:
        resolved = _resolve_surface_url(raw_script, final_url, origin)
        if resolved and resolved not in scripts:
            scripts.append(resolved)
        if len(scripts) >= _MAX_SURFACE_SCRIPTS:
            break

    js_routes: list[str] = []
    for inline in parser.inline_scripts:
        for match in _ROUTE_STRING_RE.finditer(inline):
            route = match.group(1).split("?", 1)[0].split("#", 1)[0]
            if not _SURFACE_ROUTE_RE.match(route) or route in js_routes:
                continue
            js_routes.append(route[:200])
            if len(js_routes) >= _MAX_SURFACE_ROUTES:
                break
        if len(js_routes) >= _MAX_SURFACE_ROUTES:
            break

    auth_hints: list[str] = []

    def add_hint(hint: str) -> None:
        if hint not in auth_hints and len(auth_hints) < _MAX_SURFACE_HINTS:
            auth_hints.append(hint)

    headers = response.get("headers") or {}
    status_code = response.get("status_code")
    if parser.has_password_input:
        add_hint("login_form")
    if any(
        any(token in (form.get("action") or "").lower() for token in ("login", "signin", "sign-in", "auth"))
        for form in forms
        if form.get("inputs")
    ):
        add_hint("login_form")
    if any(
        any(token in urlparse(link).path.lower() for token in ("/login", "/signin", "/sign-in"))
        for link in links
    ):
        add_hint("login_link")
    if any(
        any(token in (urlparse(url).path or "").lower() for token in ("login", "signin", "sign-in", "auth"))
        for url in redirect_chain
    ):
        add_hint("login_redirect")
    if status_code == 401:
        add_hint("authentication_required")
    elif status_code == 403:
        add_hint("access_forbidden")
    if headers.get("www-authenticate"):
        add_hint("www_authenticate")
    if headers.get("set-cookie"):
        add_hint("session_cookie_observed")

    surface: dict = {}
    if query_parameters:
        surface["query_parameters"] = query_parameters[:_MAX_SURFACE_PARAMS]
    if forms:
        surface["forms"] = forms
    if links:
        surface["links"] = links
    if scripts:
        surface["scripts"] = scripts
    if js_routes:
        surface["js_routes"] = js_routes
    if auth_hints:
        surface["auth_hints"] = auth_hints
    return surface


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
            surface = _extract_surface(
                requested_url=url,
                final_url=final_url,
                response=response,
                redirect_chain=redirect_chain,
                body=response["body"],
            )
            if surface:
                record["surface"] = surface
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
