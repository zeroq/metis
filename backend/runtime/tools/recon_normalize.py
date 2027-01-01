"""Deterministic normalizers for versioned recon tool output (#57).

Tool output is untrusted data. Parsers never evaluate code, shell out, or load
external entities. They tolerate invalid/partial lines, truncated output, and
non-zero exits so a run records limitations instead of crashing. Every record
is normalized and, when a ScopeValidator is supplied, filtered against the
engagement's approved scope before it can become an observation.
"""

from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from typing import Any
from urllib.parse import parse_qsl, urljoin, urlparse

try:
    from .network_policy import safety_block_reason
except ImportError:  # pragma: no cover - direct module loading in tests
    safety_block_reason = None

PARSER_VERSION = "1.2.0"
MCP_FETCH_RESULT_SCHEMA = "mcp.fetch.result.v1"
MAX_RECORDS = 500
MAX_REDIRECT_HOPS = 5
MAX_TEXT = 500

SUPPORTED_TOOL_IDS = frozenset(
    {
        "dns.lookup",
        "subdomain.discover",
        "nmap",
        "nmap.service",
        "tls.inspect",
        "httpx",
        "http.surface",
        "mcp.fetch",
    }
)

_HOST_RE = re.compile(r"^[A-Za-z0-9._:\[\]-]{1,253}$")
_DNS_LINE_RE = re.compile(
    r"^(?P<name>\S+?)\.?\s+(?:\d+\s+)?(?:IN\s+)?"
    r"(?P<type>A|AAAA|CNAME|MX|NS|TXT|SOA|SRV)\s+(?P<value>.+)$",
    re.IGNORECASE,
)
_TEXT_PORT_RE = re.compile(
    r"^(?P<host>\S+?)(?::|(?:\s+))(?P<port>\d{1,5})/(?P<proto>tcp|udp)\s+"
    r"(?P<state>open\|filtered|open|filtered|closed)(?:\s+(?P<service>\S+))?",
    re.IGNORECASE,
)
_IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")


def _text(value: Any, limit: int = MAX_TEXT) -> str:
    if value is None:
        return ""
    if isinstance(value, (dict, list)):
        try:
            value = json.dumps(value, sort_keys=True, default=str)
        except (TypeError, ValueError):
            value = str(value)
    cleaned = "".join(
        ch for ch in str(value) if ch == "\t" or ord(ch) >= 32 and ord(ch) != 127
    ).strip()
    if limit and len(cleaned) > limit:
        return cleaned[: max(0, limit - 1)] + "…"
    return cleaned


def _int(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _local_name(tag: Any) -> str:
    return str(tag).rsplit("}", 1)[-1].lower()


def _scope_allows(scope_validator, value: str) -> bool:
    if safety_block_reason is not None and safety_block_reason(value):
        return False
    if scope_validator is None:
        return True
    try:
        return bool(scope_validator.evaluate_target(value).allowed)
    except (AttributeError, TypeError, ValueError):
        return False


def _reject(rejected: list[dict], value: str, reason: str) -> None:
    if len(rejected) >= 100:
        return
    rejected.append({"target": _text(value, 300), "reason": _text(reason, 300)})


def _json_documents(
    text: str,
) -> tuple[list[Any], list[str]]:
    """Parse a full JSON document or newline-delimited JSON values."""
    stripped = text.strip()
    if not stripped:
        return [], []
    try:
        parsed = json.loads(stripped)
    except (json.JSONDecodeError, ValueError):
        parsed = None
    else:
        if isinstance(parsed, list):
            return parsed, []
        return [parsed], []

    documents: list[Any] = []
    errors: list[str] = []
    for line_number, line in enumerate(stripped.splitlines(), start=1):
        clean = line.strip()
        if not clean:
            continue
        try:
            documents.append(json.loads(clean))
        except (json.JSONDecodeError, ValueError):
            if len(errors) < 20:
                errors.append(f"invalid JSON on line {line_number}")
    if not documents:
        # Pure text output is handled by each parser's text fallback rather
        # than reported as malformed JSON.
        return [], []
    return documents, errors


def _string_list(value: Any) -> list[str]:
    if isinstance(value, str):
        if value.strip()[:1] == "[":
            try:
                decoded = json.loads(value)
            except (json.JSONDecodeError, ValueError):
                decoded = None
            if isinstance(decoded, list):
                value = decoded
        if isinstance(value, str):
            return [value] if value.strip() else []
    if isinstance(value, (list, tuple)):
        return [
            _text(item, 200)
            for item in value
            if item is not None and _text(item, 200)
        ]
    return []


# ------------------------------------------------------------------ parsers


def _parse_dns(stdout: str, targets: list[str], scope_validator):
    records: list[dict] = []
    warnings: list[str] = []
    rejected: list[dict] = []
    documents, errors = _json_documents(stdout)
    warnings.extend(errors)

    def emit(name: str, record_type: str, value: str) -> None:
        host = _text(name, 253).lower().rstrip(".")
        value = _text(value, 300)
        rtype = _text(record_type or "A", 16).upper()
        if not host or not value:
            warnings.append("skipped incomplete DNS record")
            return
        if not _scope_allows(scope_validator, host):
            _reject(rejected, host, "DNS record target is outside approved scope.")
            return
        record = {
            "record_type": "dns",
            "host": host,
            "name": host,
            "query_type": rtype,
            "value": value,
            "target": host,
            "summary": f"DNS {rtype} record for {host}: {value}",
        }
        if len(record["summary"]) > 400:
            record["summary"] = record["summary"][:399] + "…"
        records.append(record)

    flattened: list[Any] = []
    for document in documents:
        if isinstance(document, dict) and isinstance(document.get("records"), list):
            flattened.extend(document["records"])
        elif isinstance(document, dict) and isinstance(document.get("answers"), list):
            flattened.extend(document["answers"])
        else:
            flattened.append(document)

    if flattened:
        for item in flattened:
            if isinstance(item, str):
                host = targets[0] if targets else ""
                emit(host, "A", item)
                continue
            if not isinstance(item, dict):
                warnings.append("skipped non-object DNS record")
                continue
            name = (
                item.get("name")
                or item.get("host")
                or item.get("query")
                or (targets[0] if targets else "")
            )
            rtype = item.get("type") or item.get("record_type") or "A"
            values = (
                item.get("values")
                or item.get("addresses")
                or (item.get("value") if isinstance(item.get("value"), list) else None)
            )
            if isinstance(values, list):
                for value in values:
                    emit(str(name), str(rtype), str(value))
                continue
            value = (
                item.get("value")
                or item.get("data")
                or item.get("address")
                or item.get("target")
            )
            if value is None:
                warnings.append("skipped DNS record without value")
                continue
            emit(str(name), str(rtype), str(value))
        return records, warnings, rejected

    # Text fallback: dig-style lines and +short output.
    for raw_line in stdout.splitlines():
        line = raw_line.strip()
        if not line or line.startswith(";"):
            continue
        match = _DNS_LINE_RE.match(line)
        if match:
            emit(match.group("name"), match.group("type"), match.group("value"))
            continue
        host = targets[0] if targets else ""
        if not host:
            warnings.append("skipped DNS text line without target context")
            continue
        token = line.split()[0]
        if _IPV4_RE.match(token) or ":" in token:
            emit(host, "AAAA" if ":" in token else "A", token)
        else:
            emit(host, "CNAME", line)
    return records, warnings, rejected


def _parse_subdomains(stdout: str, targets: list[str], scope_validator):
    records: list[dict] = []
    warnings: list[str] = []
    rejected: list[dict] = []
    documents, errors = _json_documents(stdout)
    warnings.extend(errors)

    items: list[Any] = []
    for document in documents:
        if isinstance(document, dict):
            found = False
            for key in ("subdomains", "hosts", "results", "candidates"):
                if isinstance(document.get(key), list):
                    items.extend(document[key])
                    found = True
            if not found:
                items.append(document)
        elif isinstance(document, list):
            items.extend(document)
        else:
            items.append(document)

    if not documents:
        for raw_line in stdout.splitlines():
            line = raw_line.strip()
            if not line or line.startswith(("#", ";")):
                continue
            token = line.split()[0].split(",", 1)[0]
            if _HOST_RE.match(token):
                items.append({"host": token})
            else:
                warnings.append("skipped invalid subdomain line")

    for item in items:
        if isinstance(item, str):
            host = item
            source = "wordlist"
        elif isinstance(item, dict):
            host = item.get("host") or item.get("name") or item.get("subdomain")
            source = item.get("source") or item.get("wordlist") or "wordlist"
            if not host:
                warnings.append("skipped subdomain item without host")
                continue
        else:
            warnings.append("skipped non-object subdomain item")
            continue
        host = _text(host, 253).lower().rstrip(".")
        if not host or not _HOST_RE.match(host):
            warnings.append("skipped invalid subdomain host")
            continue
        if not _scope_allows(scope_validator, host):
            _reject(rejected, host, "Discovered hostname is outside approved scope.")
            continue
        records.append(
            {
                "record_type": "subdomain",
                "host": host,
                "subdomain": host,
                "name": host,
                "target": host,
                "source": _text(source, 80),
                "summary": f"Discovered subdomain {host} (source: {_text(source, 80)}).",
            }
        )
    return records, warnings, rejected


def _parse_nmap_host(host_el, scope_validator, rejected, warnings):
    records: list[dict] = []
    addresses: list[str] = []
    for address in host_el:
        if _local_name(address.tag) != "address":
            continue
        value = _text(address.attrib.get("addr"), 120)
        if value:
            addresses.append(value)
    hostname = ""
    for node in host_el.iter():
        if _local_name(node.tag) == "hostname" and node.attrib.get("name"):
            hostname = _text(node.attrib.get("name"), 253).lower().rstrip(".")
            break
    primary = hostname or (addresses[0] if addresses else "")
    if not primary:
        warnings.append("skipped nmap host without address or hostname")
        return records
    if not _scope_allows(scope_validator, primary):
        if addresses and _scope_allows(scope_validator, addresses[0]):
            primary = addresses[0]
        else:
            _reject(rejected, primary, "Nmap host is outside approved scope.")
            return records

    ports_seen = 0
    for port in host_el.iter():
        if _local_name(port.tag) != "port":
            continue
        port_id = _int(port.attrib.get("portid"))
        protocol = _text(port.attrib.get("protocol") or "tcp", 8).lower()
        if port_id is None or not 1 <= port_id <= 65535:
            warnings.append("skipped nmap port with invalid portid")
            continue
        state = "open"
        service_info: dict[str, str] = {}
        for child in port:
            if _local_name(child.tag) == "state":
                state = _text(child.attrib.get("state") or "open", 24).lower()
            elif _local_name(child.tag) == "service":
                for key in ("name", "product", "version", "extrainfo", "tunnel", "method"):
                    value = _text(child.attrib.get(key), 160)
                    if value:
                        service_info[key] = value
                cpes = [
                    _text(cpe.text, 200)
                    for cpe in child
                    if _local_name(cpe.tag) == "cpe" and _text(cpe.text, 200)
                ][:5]
                if cpes:
                    service_info["cpe"] = cpes
        if state == "closed":
            continue
        ports_seen += 1
        service_label = service_info.get("name", "")
        summary = f"Port {port_id}/{protocol} {state} on {primary}"
        if service_label:
            summary += f" ({service_label}"
            for key in ("product", "version"):
                if service_info.get(key):
                    summary += f" {service_info[key]}"
            summary += ")"
        records.append(
            {
                "record_type": "port",
                "host": primary,
                "target": primary,
                "addresses": addresses[:8],
                "port": port_id,
                "protocol": protocol,
                "state": state,
                "service": service_info,
                "summary": _text(summary + ".", 400),
            }
        )
        if ports_seen >= MAX_RECORDS:
            break
    return records


def _parse_nmap(stdout: str, targets: list[str], scope_validator):
    records: list[dict] = []
    warnings: list[str] = []
    rejected: list[dict] = []
    text = stdout.strip()
    if not text:
        return records, warnings, rejected

    if "<" in text:
        if re.search(r"<!ENTITY", text, flags=re.IGNORECASE) or re.search(
            r"<!DOCTYPE[^>]*\[", text, flags=re.IGNORECASE | re.DOTALL
        ):
            warnings.append("rejected XML with DTD/entity declarations")
            return records, warnings, rejected
        try:
            root = ET.fromstring(text)
            hosts = [node for node in root.iter() if _local_name(node.tag) == "host"]
        except ET.ParseError:
            hosts = []
            for chunk in re.findall(r"<host\b.*?</host>", text, flags=re.DOTALL | re.IGNORECASE):
                try:
                    hosts.append(ET.fromstring(chunk))
                except ET.ParseError:
                    continue
            if hosts:
                warnings.append("recovered partial nmap XML host elements")
            else:
                warnings.append("could not parse nmap XML output")
                return records, warnings, rejected
        for host_el in hosts:
            records.extend(
                _parse_nmap_host(host_el, scope_validator, rejected, warnings)
            )
        return records, warnings, rejected

    # Plain-text fallback ("host:port/proto open service" or host port/proto).
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        match = _TEXT_PORT_RE.match(line)
        if not match:
            warnings.append("skipped unrecognized nmap text line")
            continue
        host = match.group("host").lower().rstrip(".")
        port = int(match.group("port"))
        if not _scope_allows(scope_validator, host):
            _reject(rejected, host, "Nmap host is outside approved scope.")
            continue
        state = match.group("state")
        service = match.group("service") or ""
        records.append(
            {
                "record_type": "port",
                "host": host,
                "target": host,
                "port": port,
                "protocol": match.group("proto").lower(),
                "state": state,
                "service": {"name": service} if service else {},
                "summary": _text(
                    f"Port {port}/{match.group('proto').lower()} {state} on {host}"
                    + (f" ({service})" if service else "")
                    + ".",
                    400,
                ),
            }
        )
    return records, warnings, rejected


def _parse_tls(stdout: str, targets: list[str], scope_validator):
    records: list[dict] = []
    warnings: list[str] = []
    rejected: list[dict] = []
    documents, errors = _json_documents(stdout)
    warnings.extend(errors)
    if not documents:
        # key: value / key=value text fallback (openssl-like).
        text_doc: dict[str, Any] = {}
        text_cert: dict[str, Any] = {}
        sans: list[str] = []
        for raw_line in stdout.splitlines():
            line = raw_line.strip()
            if not line:
                continue
            if "=" in line:
                key, _, value = line.partition("=")
            elif ":" in line:
                key, _, value = line.partition(":")
            else:
                warnings.append("skipped unrecognized TLS text line")
                continue
            key_norm = re.sub(r"[^a-z0-9]+", "_", key.strip().lower()).strip("_")
            value = value.strip()
            if not key_norm or not value:
                warnings.append("skipped unrecognized TLS text line")
                continue
            if key_norm in {
                "subject",
                "issuer",
                "serial",
                "serial_number",
                "not_before",
                "not_after",
                "valid_from",
                "valid_to",
                "fingerprint_sha256",
                "sha256",
            }:
                text_cert[key_norm] = value
            elif key_norm in {
                "san",
                "sans",
                "dns_names",
                "subject_alt_name",
                "subject_alt_names",
            }:
                sans.extend(
                    part.strip()
                    for part in re.split(r"[, ]+", value)
                    if part.strip()
                )
            elif key_norm == "ssl_version":
                text_doc["protocol"] = value
            elif key_norm in {"protocol", "tls_version", "cipher", "cipher_suite"}:
                text_doc["cipher" if key_norm == "cipher_suite" else key_norm] = value
            elif key_norm in {"host", "hostname"}:
                text_doc["host"] = value
            elif key_norm == "port":
                text_doc["port"] = value
            else:
                warnings.append("skipped unrecognized TLS text line")
        if sans:
            text_cert["sans"] = sans
        if text_cert:
            text_doc["certificate"] = text_cert
        if text_doc:
            documents.append(text_doc)
    for document in documents:
        if not isinstance(document, dict):
            warnings.append("skipped non-object TLS output")
            continue
        cert = document.get("certificate")
        if not isinstance(cert, dict):
            cert = document
        host = (
            document.get("host")
            or document.get("name")
            or document.get("target")
            or (targets[0] if targets else "")
        )
        host = _text(host, 253).lower().rstrip(".")
        if host and "://" in host:
            host = urlparse(host).hostname or ""
        port = _int(document.get("port")) or 443
        if not host:
            warnings.append("skipped TLS record without host")
            continue
        if not _scope_allows(scope_validator, host):
            _reject(rejected, host, "TLS target is outside approved scope.")
            continue
        normalized_cert: dict[str, Any] = {}
        for key in (
            "subject",
            "issuer",
            "serial",
            "serial_number",
            "not_before",
            "not_after",
            "valid_from",
            "valid_to",
            "fingerprint_sha256",
            "sha256",
            "sans",
            "san",
            "dns_names",
        ):
            value = cert.get(key)
            if value is None:
                continue
            if key in ("sans", "san", "dns_names"):
                normalized_cert["sans"] = _string_list(value)[:100]
            else:
                normalized_cert[key] = _text(value, 300)
        normalized: dict[str, Any] = {
            "record_type": "tls",
            "host": host,
            "target": host,
            "port": port,
            "certificate": normalized_cert,
        }
        for key in ("tls_version", "cipher", "protocol"):
            value = document.get(key)
            if value is not None:
                normalized[key] = _text(value, 120)
        if not normalized_cert and not any(
            key in normalized for key in ("tls_version", "cipher", "protocol")
        ):
            warnings.append("skipped TLS record without certificate metadata")
            continue
        subject = normalized_cert.get("subject", "")
        issuer = normalized_cert.get("issuer", "")
        expires = normalized_cert.get("not_after") or normalized_cert.get(
            "valid_to", ""
        )
        summary = f"TLS certificate for {host}:{port}"
        if subject:
            summary += f" subject={_text(subject, 120)}"
        if issuer:
            summary += f" issuer={_text(issuer, 120)}"
        if expires:
            summary += f" expires={_text(expires, 60)}"
        normalized["summary"] = _text(summary + ".", 400)
        records.append(normalized)
    return records, warnings, rejected


def _header_value(value: Any) -> str:
    if isinstance(value, (list, tuple)):
        for item in value:
            text = _header_value(item)
            if text:
                return text
        return ""
    if isinstance(value, dict):
        return _header_value(value.get("value", value.get("values")))
    if isinstance(value, str) and value.strip()[:1] in ("[", "{"):
        try:
            decoded = json.loads(value)
        except (json.JSONDecodeError, ValueError):
            decoded = None
        if isinstance(decoded, (list, dict)):
            return _header_value(decoded)
    return _text(value, 400)


def _normalize_headers(value: Any) -> dict[str, str]:
    headers: dict[str, str] = {}
    if isinstance(value, dict):
        for index, (key, item) in enumerate(value.items()):
            if index >= 50:
                break
            key_text = _text(key, 80).lower()
            if key_text:
                headers[key_text] = _header_value(item)
    elif isinstance(value, list):
        for item in value[:50]:
            if isinstance(item, str) and ":" in item:
                key, _, val = item.partition(":")
                key_text = _text(key, 80).lower()
                if key_text:
                    headers[key_text] = _text(val, 400)
            elif isinstance(item, dict):
                key_text = _text(item.get("name") or item.get("key"), 80).lower()
                if key_text:
                    headers[key_text] = _header_value(
                        item.get("value", item.get("values"))
                    )
    return headers


def _normalize_tls_value(value: Any) -> Any:
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, dict):
        return {
            _text(key, 80): (
                _string_list(item)[:30]
                if isinstance(item, list)
                else _text(item, 300)
                if isinstance(item, (str, int, float))
                else _normalize_tls_value(item)
            )
            for key, item in list(value.items())[:50]
        }
    if isinstance(value, list):
        return _string_list(value)[:30]
    return _text(value, 300)


_SURFACE_ROUTE_RE = re.compile(
    r"^/[A-Za-z0-9._~!$&'()*+,;=:@%/?-]{0,200}$"
)
_MAX_SURFACE_FORMS = 20
_MAX_SURFACE_INPUTS = 40
_MAX_SURFACE_LINKS = 40
_MAX_SURFACE_SCRIPTS = 30
_MAX_SURFACE_ROUTES = 30
_MAX_SURFACE_PARAMS = 30
_MAX_SURFACE_HINTS = 10


def _same_host(candidate_url: str, observed_host: str) -> bool:
    hostname = urlparse(candidate_url).hostname
    return bool(hostname and observed_host and hostname.lower().rstrip(".") == observed_host)


def _surface_url(raw: Any, base_url: str) -> str:
    text = _text(raw, 1000)
    if not text or text.startswith(("javascript:", "data:", "mailto:", "tel:", "#")):
        return ""
    if text.startswith("//"):
        text = f"{urlparse(base_url).scheme or 'http'}:{text}"
    resolved = urljoin(base_url, text)
    parsed = urlparse(resolved)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return ""
    return resolved[:1000]


def _surface_path(raw: Any) -> str:
    text = _text(raw, 240)
    if not text or not text.startswith("/") or text.startswith("//"):
        return ""
    if not _SURFACE_ROUTE_RE.match(text):
        return ""
    return text[:200]


def _normalize_surface(
    item: dict,
    *,
    url: str,
    parsed,
    scope_validator,
    rejected: list[dict],
    warnings: list[str],
) -> dict:
    """Normalize bounded page-level recon surface fields (#66).

    Only names/types/paths/URLs are retained; input values, bodies, cookies,
    and credentials are never part of the surface output. Out-of-scope links
    and form targets are rejected rather than followed or materialized.
    """
    raw_surface = item.get("surface") if isinstance(item.get("surface"), dict) else {}
    observed_host = (parsed.hostname or "").lower().rstrip(".")
    query_parameters: list[str] = []
    for name, _value in parse_qsl(parsed.query, keep_blank_values=True):
        clean = _text(name, 120)
        if clean and clean not in query_parameters:
            query_parameters.append(clean)
    raw_query = raw_surface.get("query_parameters") or item.get("query_parameters") or []
    if isinstance(raw_query, str):
        raw_query = [raw_query]
    if isinstance(raw_query, list):
        for raw_name in raw_query[: _MAX_SURFACE_PARAMS * 2]:
            clean = _text(raw_name, 120)
            if clean and clean not in query_parameters:
                query_parameters.append(clean)

    forms: list[dict] = []
    raw_forms = raw_surface.get("forms") or item.get("forms") or []
    if isinstance(raw_forms, list):
        for raw_form in raw_forms[:_MAX_SURFACE_FORMS * 2]:
            if not isinstance(raw_form, dict):
                continue
            if len(forms) >= _MAX_SURFACE_FORMS:
                break
            method = _text(raw_form.get("method") or "GET", 16).upper() or "GET"
            if method not in ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"):
                method = "GET"
            action = ""
            raw_action = raw_form.get("action")
            raw_action_text = raw_action.strip() if isinstance(raw_action, str) else ""
            skip_form = False
            if raw_action_text:
                resolved_action = _surface_url(raw_action_text, url)
                if resolved_action and not _same_host(resolved_action, observed_host):
                    warnings.append("skipped cross-origin form action")
                    skip_form = True
                elif resolved_action:
                    if not _scope_allows(scope_validator, resolved_action):
                        _reject(
                            rejected,
                            resolved_action,
                            "Form action is outside approved scope.",
                        )
                        skip_form = True
                    else:
                        action = resolved_action
                else:
                    skip_form = True
            if skip_form:
                continue
            inputs: list[dict] = []
            raw_inputs = raw_form.get("inputs") or raw_form.get("fields") or []
            if isinstance(raw_inputs, list):
                for raw_input in raw_inputs[:_MAX_SURFACE_INPUTS * 2]:
                    if len(inputs) >= _MAX_SURFACE_INPUTS:
                        break
                    if isinstance(raw_input, dict):
                        name = _text(
                            raw_input.get("name")
                            or raw_input.get("id")
                            or raw_input.get("field"),
                            80,
                        )
                        input_type = _text(
                            raw_input.get("type") or raw_input.get("kind"),
                            40,
                        ).lower()
                    else:
                        name = _text(raw_input, 80)
                        input_type = ""
                    if not name:
                        continue
                    # Never retain input values/defaults, even when supplied.
                    entry = {"name": name}
                    if input_type:
                        entry["type"] = input_type
                    if entry not in inputs:
                        inputs.append(entry)
            if not action and not inputs:
                continue
            form: dict[str, Any] = {"method": method}
            if action:
                form["action"] = action
            if inputs:
                form["inputs"] = inputs
            if form not in forms:
                forms.append(form)

    def normalize_urls(raw_values: Any, *, limit: int, label: str) -> list[str]:
        values: list[str] = []
        if isinstance(raw_values, str):
            raw_values = [raw_values]
        if not isinstance(raw_values, list):
            return values
        for raw_value in raw_values[: limit * 3]:
            if len(values) >= limit:
                break
            if isinstance(raw_value, dict):
                raw_value = (
                    raw_value.get("url")
                    or raw_value.get("href")
                    or raw_value.get("src")
                    or raw_value.get("location")
                )
            candidate = _surface_url(raw_value, url)
            if not candidate:
                continue
            if not _same_host(candidate, observed_host):
                warnings.append(f"skipped cross-origin page {label}")
                continue
            if not _scope_allows(scope_validator, candidate):
                _reject(
                    rejected,
                    candidate,
                    f"Discovered page {label} is outside approved scope.",
                )
                continue
            if candidate not in values:
                values.append(candidate)
        return values

    links = normalize_urls(
        raw_surface.get("links") or item.get("links") or [],
        limit=_MAX_SURFACE_LINKS,
        label="link",
    )
    scripts = normalize_urls(
        raw_surface.get("scripts") or item.get("scripts") or [],
        limit=_MAX_SURFACE_SCRIPTS,
        label="script",
    )
    js_routes: list[str] = []
    raw_routes = raw_surface.get("js_routes") or item.get("js_routes") or []
    if isinstance(raw_routes, str):
        raw_routes = [raw_routes]
    if isinstance(raw_routes, list):
        origin = f"{parsed.scheme}://{parsed.netloc}"
        for raw_route in raw_routes[: _MAX_SURFACE_ROUTES * 3]:
            route = _surface_path(raw_route)
            if not route or route in js_routes:
                continue
            route_url = urljoin(origin + "/", route.lstrip("/"))
            if not _scope_allows(scope_validator, route_url):
                continue
            js_routes.append(route)
            if len(js_routes) >= _MAX_SURFACE_ROUTES:
                break

    auth_hints: list[str] = []
    raw_hints = raw_surface.get("auth_hints") or item.get("auth_hints") or []
    if isinstance(raw_hints, str):
        raw_hints = [raw_hints]
    if isinstance(raw_hints, list):
        for raw_hint in raw_hints[:_MAX_SURFACE_HINTS * 2]:
            hint = _text(raw_hint, 60).lower().strip()
            if re.fullmatch(r"[a-z][a-z0-9_]{1,39}", hint) and hint not in auth_hints:
                auth_hints.append(hint)
            if len(auth_hints) >= _MAX_SURFACE_HINTS:
                break

    surface: dict[str, Any] = {}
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


def _parse_http(stdout: str, targets: list[str], scope_validator):
    records: list[dict] = []
    warnings: list[str] = []
    rejected: list[dict] = []
    documents, errors = _json_documents(stdout)
    warnings.extend(errors)
    items: list[Any] = []
    for document in documents:
        if isinstance(document, list):
            items.extend(document)
        elif isinstance(document, dict) and isinstance(document.get("results"), list):
            items.extend(document["results"])
        else:
            items.append(document)

    for item in items:
        if not isinstance(item, dict):
            warnings.append("skipped non-object HTTP result")
            continue
        url = _text(item.get("url") or item.get("endpoint"), 1000)
        if not url.startswith(("http://", "https://")):
            warnings.append("skipped HTTP result without http(s) URL")
            continue
        parsed = urlparse(url)
        if not parsed.hostname:
            warnings.append("skipped HTTP result with invalid URL")
            continue
        if not _scope_allows(scope_validator, url):
            _reject(rejected, url, "HTTP result URL is outside approved scope.")
            continue
        headers = _normalize_headers(item.get("headers") or item.get("header"))
        server = _header_value(
            item.get("server")
            or item.get("web_server")
            or item.get("webserver")
        )[:200]
        if not server:
            server = headers.get("server", "")[:200]
        if server and "server" not in headers:
            headers["server"] = server
        content_type = _header_value(
            item.get("content_type") or headers.get("content-type")
        )[:200]
        if content_type and "content-type" not in headers:
            headers["content-type"] = content_type
        method = _text(item.get("method") or "GET", 16).upper() or "GET"
        content_length = _int(item.get("content_length"))
        technologies = _string_list(
            item.get("technologies")
            or item.get("tech")
            or item.get("technology")
            or item.get("technology_hints")
        )[:50]
        status_code = _int(
            item.get(
                "status_code",
                item.get("status-code", item.get("status")),
            )
        )
        title = _text(item.get("title"), 300)
        tls = _normalize_tls_value(item.get("tls") or item.get("tls_data"))
        if tls is None and parsed.scheme == "https":
            tls = {"enabled": True}

        redirect_chain: list[str] = []
        raw_redirects = (
            item.get("redirect_chain")
            or item.get("redirects")
            or item.get("chain")
            or []
        )
        if isinstance(raw_redirects, str):
            raw_redirects = [raw_redirects]
        if not isinstance(raw_redirects, list):
            raw_redirects = []
        if item.get("location"):
            raw_redirects = [*raw_redirects, item.get("location")]
        elif headers.get("location"):
            raw_redirects = [*raw_redirects, headers["location"]]
        for raw_redirect in raw_redirects[:MAX_REDIRECT_HOPS]:
            if isinstance(raw_redirect, dict):
                raw_redirect = (
                    raw_redirect.get("url")
                    or raw_redirect.get("location")
                    or raw_redirect.get("target")
                )
            redirect_url = _text(raw_redirect, 1000)
            if not redirect_url:
                continue
            if not redirect_url.startswith(("http://", "https://")):
                redirect_url = urljoin(url, redirect_url)
            if not _scope_allows(scope_validator, redirect_url):
                _reject(
                    rejected,
                    redirect_url,
                    "Redirect target is outside approved scope and was not followed.",
                )
                break
            if redirect_url not in redirect_chain:
                redirect_chain.append(redirect_url)
        if len(raw_redirects) > MAX_REDIRECT_HOPS and len(redirect_chain) >= MAX_REDIRECT_HOPS:
            warnings.append("redirect chain truncated to bounded hop limit")

        surface = _normalize_surface(
            item,
            url=url,
            parsed=parsed,
            scope_validator=scope_validator,
            rejected=rejected,
            warnings=warnings,
        )
        derived_hints: list[str] = []
        if status_code == 401:
            derived_hints.append("authentication_required")
        elif status_code == 403:
            derived_hints.append("access_forbidden")
        for redirect_url in redirect_chain:
            redirect_path = (urlparse(redirect_url).path or "").lower()
            if any(token in redirect_path for token in ("login", "signin", "sign-in", "auth")):
                derived_hints.append("login_redirect")
                break
        existing_hints = list(surface.get("auth_hints") or [])
        for hint in derived_hints:
            if hint not in existing_hints:
                existing_hints.append(hint)
        if existing_hints:
            surface["auth_hints"] = existing_hints[:_MAX_SURFACE_HINTS]

        summary = f"HTTP {status_code if status_code is not None else 'response'} {url}"
        if title:
            summary += f' title="{title}"'
        if technologies:
            summary += f" tech={', '.join(technologies[:6])}"
        record: dict[str, Any] = {
            "record_type": "http",
            "url": url,
            "target": parsed.hostname.lower().rstrip("."),
            "host": parsed.hostname.lower().rstrip("."),
            "scheme": parsed.scheme.lower(),
            "port": parsed.port,
            "path": parsed.path or "/",
            "method": method,
            "status_code": status_code,
            "title": title,
            "headers": headers,
            "server": server,
            "content_type": content_type,
            "technologies": technologies,
            "technology_hints": technologies,
            "tls": tls,
            "redirect_chain": redirect_chain,
            "summary": _text(summary + ".", 500),
        }
        if content_length is not None:
            record["content_length"] = content_length
        if surface:
            record["surface"] = surface
        records.append(record)

        raw_paths = (
            item.get("safe_paths")
            or item.get("paths")
            or item.get("discovered_paths")
            or []
        )
        if not isinstance(raw_paths, list):
            raw_paths = []
        origin = f"{parsed.scheme}://{parsed.netloc}"
        for index, raw_path in enumerate(raw_paths[:50]):
            if isinstance(raw_path, dict):
                path_value = (
                    raw_path.get("path")
                    or raw_path.get("url")
                    or raw_path.get("name")
                )
                path_status = _int(
                    raw_path.get("status_code", raw_path.get("status"))
                )
                path_title = _text(raw_path.get("title"), 200)
            else:
                path_value = raw_path
                path_status = None
                path_title = ""
            if not path_value:
                continue
            path_text = _text(path_value, 500)
            if not path_text.startswith(("http://", "https://")):
                path_text = urljoin(origin + "/", path_text.lstrip("/"))
            path_parsed = urlparse(path_text)
            if not path_parsed.hostname:
                warnings.append("skipped invalid HTTP safe path")
                continue
            if not _scope_allows(scope_validator, path_text):
                _reject(
                    rejected,
                    path_text,
                    "Discovered path is outside approved scope.",
                )
                continue
            path_summary = (
                f"HTTP path {path_parsed.path or '/'} on {path_parsed.hostname}"
                + (f": {path_status}" if path_status is not None else "")
                + (f' title="{path_title}"' if path_title else "")
                + "."
            )
            records.append(
                {
                    "record_type": "http_path",
                    "url": path_text,
                    "target": path_parsed.hostname.lower().rstrip("."),
                    "host": path_parsed.hostname.lower().rstrip("."),
                    "scheme": path_parsed.scheme.lower(),
                    "port": path_parsed.port,
                    "path": path_parsed.path or "/",
                    "status_code": path_status,
                    "title": path_title,
                    "parent_url": url,
                    "summary": _text(path_summary, 400),
                }
            )
    return records, warnings, rejected


# --------------------------------------------------------------- mcp.fetch

_MCP_FETCH_HEADER_PREFIX = "Contents of "
_MCP_FETCH_ERROR_RE = re.compile(r"<error>(.*?)</error>", re.IGNORECASE | re.DOTALL)
_MCP_FETCH_TITLE_HTML_RE = re.compile(
    r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL
)
_MCP_FETCH_HEADING_RE = re.compile(r"^\s{0,3}#{1,6}\s+(.+?)\s*#*\s*$")


def _fetch_title(content: str) -> str:
    """Extract a bounded title from fetched markdown/HTML content only."""
    window = content[:8192]
    match = _MCP_FETCH_TITLE_HTML_RE.search(window)
    if match:
        title = _text(re.sub(r"\s+", " ", match.group(1)), 300)
        if title:
            return title
    for line in window.splitlines():
        match = _MCP_FETCH_HEADING_RE.match(line)
        if match:
            title = _text(match.group(1), 300)
            if title:
                return title
    return ""


def _parse_mcp_fetch(stdout: str, targets: list[str], scope_validator):
    """Parse versioned mcp-server-fetch text output into bounded HTTP facts.

    Only bounded metadata (URL-derived endpoint fields and an optional title)
    is retained. Fetched body content is never copied into normalized records
    or observations. Malformed, error-marked, or truncated results emit no
    observation records so untrusted partial bodies cannot become facts.
    """
    records: list[dict] = []
    warnings: list[str] = []
    rejected: list[dict] = []
    text = stdout or ""
    if not text.strip():
        return records, warnings, rejected

    content_type = ""
    if text.startswith("Content type "):
        first, sep, rest = text.partition("\n")
        if (
            not sep
            or "cannot be simplified to markdown" not in first
            or not rest.strip()
        ):
            warnings.append("malformed mcp.fetch output prefix")
            return records, warnings, rejected
        content_type = _text(
            first[len("Content type ") :].split(
                " cannot be simplified to markdown", 1
            )[0],
            200,
        )
        text = rest

    header, sep, content = text.partition("\n")
    if not sep or not header.startswith(_MCP_FETCH_HEADER_PREFIX):
        warnings.append(
            "malformed mcp.fetch output: missing Contents of <url> header"
        )
        return records, warnings, rejected
    raw_url = header[len(_MCP_FETCH_HEADER_PREFIX) :].strip()
    if raw_url.endswith(":"):
        raw_url = raw_url[:-1].rstrip()
    url = _text(raw_url, 1000)
    if not url or any(ch.isspace() for ch in url):
        warnings.append("malformed mcp.fetch output: invalid fetched URL")
        return records, warnings, rejected
    parsed = urlparse(url)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
        warnings.append("malformed mcp.fetch output: invalid fetched URL")
        return records, warnings, rejected
    if not _scope_allows(scope_validator, url):
        _reject(rejected, url, "Fetched URL is outside approved scope.")
        warnings.append("mcp.fetch URL is outside approved scope")
        return records, warnings, rejected

    error_match = _MCP_FETCH_ERROR_RE.search(content)
    if error_match:
        detail = _text(error_match.group(1), 200)
        lowered = detail.lower()
        if "no more content available" in lowered:
            warnings.append(
                "mcp.fetch returned no more content available; no observation emitted"
            )
        elif "content truncated" in lowered:
            warnings.append(
                "mcp.fetch content was truncated; no observation emitted"
            )
        else:
            warnings.append(
                f"mcp.fetch returned an error marker: {detail or 'unspecified'}"
            )
        return records, warnings, rejected

    host = (parsed.hostname or "").lower().rstrip(".")
    try:
        port = parsed.port
    except ValueError:
        warnings.append("malformed mcp.fetch output: invalid fetched URL port")
        return records, warnings, rejected
    path = parsed.path or "/"
    title = _fetch_title(content)
    content_length = len(content)
    summary = f"Fetched {url} via mcp.fetch"
    if title:
        summary += f' title="{title}"'
    summary = _text(summary + f" ({content_length} chars).", 500)
    record: dict[str, Any] = {
        "record_type": "http",
        "url": url[:1000],
        "target": host,
        "host": host,
        "scheme": parsed.scheme.lower(),
        "port": port,
        "path": path[:1000],
        "method": "GET",
        "status_code": None,
        "title": title,
        "headers": {},
        "server": "",
        "content_type": content_type,
        "technologies": [],
        "technology_hints": [],
        "tls": None,
        "redirect_chain": [],
        "content_length": content_length,
        "summary": summary,
    }
    records.append(record)
    return records, warnings, rejected


_PARSERS = {
    "dns.lookup": _parse_dns,
    "subdomain.discover": _parse_subdomains,
    "nmap": _parse_nmap,
    "nmap.service": _parse_nmap,
    "tls.inspect": _parse_tls,
    "httpx": _parse_http,
    "http.surface": _parse_http,
    "mcp.fetch": _parse_mcp_fetch,
}


def _redact(value: Any) -> Any:
    try:
        from apps.events.sanitize import sanitize_data

        return sanitize_data(value)
    except ImportError:
        return value


def normalize_tool_output(
    *,
    tool_id: str,
    stdout: str = "",
    stderr: str = "",
    exit_code: int | None = 0,
    truncated: bool = False,
    targets: list[str] | None = None,
    invocation_id: str | None = None,
    tool_version: str = "",
    catalog_commit_hash: str = "",
    scope_validator=None,
) -> dict[str, Any]:
    """Return a deterministic, JSON-safe normalized representation of output."""
    targets = [str(target) for target in (targets or [])]
    base: dict[str, Any] = {
        "parser_version": PARSER_VERSION,
        "tool_id": tool_id,
        "tool_version": tool_version,
        "catalog_commit_hash": catalog_commit_hash,
        "invocation_id": invocation_id,
        "profile": "recon",
        "parse_status": "unsupported",
        "truncated": bool(truncated),
        "exit_code": exit_code,
        "records": [],
        "observation_records": [],
        "warnings": [],
        "rejected": [],
        "stderr_summary": _text(stderr, 500),
    }
    if tool_id == "mcp.fetch":
        base["result_schema"] = MCP_FETCH_RESULT_SCHEMA
    parser = _PARSERS.get(tool_id)
    if parser is None:
        return _redact(base)

    records, warnings, rejected = parser(
        stdout or "", targets, scope_validator
    )
    if tool_id == "mcp.fetch":
        if records and exit_code not in (0, None):
            records = []
            warnings.append(
                "mcp.fetch exited with an error; fetch result not emitted"
            )
        if records and truncated:
            records = []
            warnings.append(
                "mcp.fetch output was truncated by output limit; fetch result not emitted"
            )
    if not warnings:
        warnings = []
    warnings = [_text(warning, 200) for warning in warnings[:50]]
    if exit_code not in (0, None) and len(warnings) < 50:
        warnings.append(f"tool exited with code {exit_code}")
    if truncated and len(warnings) < 50:
        warnings.append("tool output was truncated by output limit")

    records = records[:MAX_RECORDS]
    observation_records = list(records)
    if exit_code not in (0, None) and not records:
        parse_status = "error"
    elif not records:
        parse_status = "error" if (warnings and stdout.strip()) else "empty"
        if truncated:
            parse_status = "error"
    elif truncated or warnings or rejected:
        parse_status = "partial"
    else:
        parse_status = "ok"

    base.update(
        {
            "parse_status": parse_status,
            "records": _redact(records),
            "observation_records": _redact(observation_records),
            "warnings": warnings,
            "rejected": _redact(rejected[:100]),
        }
    )
    return _redact(base)
