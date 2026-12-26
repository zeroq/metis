"""Normalized recon service/technology inventory helpers (#65).

Inventory is *derived* metadata: raw observations and evidence remain
immutable. Merging is deterministic, bounded, and idempotent so replay or
backfill cannot duplicate ports, technologies, URLs, or provenance entries.
Only values present in observations are recorded; versions are never guessed.
"""

from __future__ import annotations

import copy
import json
import re
from typing import Any
from urllib.parse import urlparse

from apps.events.sanitize import sanitize_data, sanitize_text

INVENTORY_SCHEMA_VERSION = 1
MAX_PORTS = 100
MAX_HTTP_PER_PORT = 50
MAX_TECH_PER_PORT = 50
MAX_URLS_PER_PORT = 50
MAX_TARGET_URLS = 100
MAX_TECH_HINTS = 50
MAX_EVIDENCE_REFS = 20
MAX_SOURCES = 20
MAX_GLOBAL_TECHNOLOGIES = 100

_SERVICE_FIELDS = ("name", "product", "version", "extrainfo", "tunnel", "method")
_SOURCE_FIELDS = (
    "tool_id",
    "tool_version",
    "parser_version",
    "invocation_id",
    "agent_id",
    "agent_run_id",
    "task_id",
    "event_id",
    "message_id",
)
_TECH_VERSION_RE = re.compile(r"^([A-Za-z][A-Za-z0-9 .+_-]{0,78}?)/([0-9][A-Za-z0-9._+-]{0,39})")


def scalar_text(value: Any, limit: int = 300) -> str:
    """Return a clean scalar string, unwrapping list/dict/JSON-list values."""
    if value is None or isinstance(value, bool):
        return ""
    if isinstance(value, (list, tuple)):
        for item in value:
            text = scalar_text(item, limit)
            if text:
                return text
        return ""
    if isinstance(value, dict):
        return scalar_text(value.get("value", value.get("values")), limit)
    text = str(value).strip()
    if text[:1] in ("[", "{"):
        try:
            decoded = json.loads(text)
        except (json.JSONDecodeError, ValueError):
            decoded = None
        if isinstance(decoded, (list, dict)):
            return scalar_text(decoded, limit)
    return sanitize_text(text, max_length=limit) if text else ""


def string_list(value: Any, *, limit: int, item_limit: int = 300) -> list[str]:
    if isinstance(value, str):
        stripped = value.strip()
        if stripped[:1] == "[":
            try:
                decoded = json.loads(stripped)
            except (json.JSONDecodeError, ValueError):
                decoded = None
            if isinstance(decoded, list):
                value = decoded
            else:
                value = [stripped]
        else:
            value = [stripped] if stripped else []
    if not isinstance(value, (list, tuple)):
        return []
    result: list[str] = []
    for item in value:
        text = scalar_text(item, item_limit)
        if text and text not in result:
            result.append(text)
        if len(result) >= limit:
            break
    return result


def _int(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    try:
        number = int(value)
    except (TypeError, ValueError):
        return None
    return number


def _merge_strings(existing: Any, incoming: Any, *, limit: int, item_limit: int = 300, sort: bool = True) -> list[str]:
    merged = string_list(existing, limit=limit, item_limit=item_limit)
    for item in string_list(incoming, limit=limit, item_limit=item_limit):
        if item not in merged:
            merged.append(item)
    merged = merged[:limit]
    return sorted(merged) if sort else merged


def _source_ref(facts: dict, provenance: dict | None) -> dict:
    source: dict[str, str] = {}
    fact_source = facts.get("source") if isinstance(facts.get("source"), dict) else {}
    provenance = provenance if isinstance(provenance, dict) else {}
    for key in _SOURCE_FIELDS:
        value = fact_source.get(key) or provenance.get(key)
        if value is None or value == "":
            continue
        text = scalar_text(value, 160)
        if text:
            source[key] = text
    return source


def _merge_source(existing: list, incoming: dict) -> list:
    entries = [item for item in (existing or []) if isinstance(item, dict)]
    if incoming:
        entries.append(incoming)
    seen: dict[str, dict] = {}
    for entry in entries:
        clean = {
            key: scalar_text(entry.get(key), 160)
            for key in _SOURCE_FIELDS
            if scalar_text(entry.get(key), 160)
        }
        if clean:
            seen[json.dumps(clean, sort_keys=True)] = clean
    ordered = [seen[key] for key in sorted(seen)]
    return ordered[:MAX_SOURCES]


def _technology_entry(name: Any, version: Any, source: str) -> dict | None:
    clean_name = scalar_text(name, 120)
    if not clean_name:
        return None
    entry: dict[str, Any] = {"name": clean_name, "source": scalar_text(source, 40)}
    clean_version = scalar_text(version, 80)
    if clean_version:
        entry["version"] = clean_version
    return entry


def _parse_technology_label(value: str, source: str) -> list[dict]:
    results: list[dict] = []
    text = scalar_text(value, 160)
    if not text:
        return results
    match = _TECH_VERSION_RE.match(text)
    if match:
        entry = _technology_entry(match.group(1), match.group(2), source)
        if entry:
            results.append(entry)
    entry = _technology_entry(text, None, source)
    if entry and entry not in results:
        results.append(entry)
    return results


def _merge_technologies(existing: Any, incoming: Any) -> list[dict]:
    merged: dict[tuple[str, str, str], dict] = {}
    for collection in (existing or [], incoming or []):
        if not isinstance(collection, list):
            continue
        for entry in collection:
            if not isinstance(entry, dict):
                continue
            clean = _technology_entry(entry.get("name"), entry.get("version"), entry.get("source") or "observation")
            if not clean:
                continue
            key = (
                clean["name"].lower(),
                clean.get("version", ""),
                clean["source"].lower(),
            )
            merged.setdefault(key, clean)
    ordered = sorted(
        merged.values(),
        key=lambda item: (
            item["name"].lower(),
            item.get("version", ""),
            item["source"].lower(),
        ),
    )
    return ordered[:MAX_TECH_PER_PORT]


def _http_technology_entries(facts: dict) -> list[dict]:
    tool_id = ""
    source_info = facts.get("source") if isinstance(facts.get("source"), dict) else {}
    if source_info.get("tool_id"):
        tool_id = scalar_text(source_info.get("tool_id"), 40)
    base_source = tool_id or "http"
    entries: list[dict] = []
    server = scalar_text(facts.get("server"), 200)
    if server:
        for entry in _parse_technology_label(server, f"{base_source}:server"):
            if entry not in entries:
                entries.append(entry)
    for label in string_list(facts.get("technologies"), limit=30, item_limit=120):
        for entry in _parse_technology_label(label, base_source):
            if entry not in entries:
                entries.append(entry)
    return entries


def _nmap_service_technologies(service: dict) -> list[dict]:
    entries: list[dict] = []
    if not isinstance(service, dict):
        return entries
    name = scalar_text(service.get("product") or service.get("name"), 120)
    version = scalar_text(service.get("version"), 80)
    entry = _technology_entry(name, version, "nmap")
    if entry:
        entries.append(entry)
    return entries


def _merge_http_entry(existing: dict | None, incoming: dict) -> dict:
    base = copy.deepcopy(existing) if isinstance(existing, dict) else {}
    for key in (
        "url",
        "method",
        "scheme",
        "host",
        "path",
        "title",
        "server",
        "content_type",
        "behavior",
    ):
        if incoming.get(key):
            base[key] = incoming[key]
    for key in ("port", "status_code"):
        if incoming.get(key) is not None:
            base[key] = incoming[key]
    if incoming.get("technologies"):
        base["technologies"] = _merge_strings(
            base.get("technologies"), incoming.get("technologies"), limit=30, item_limit=120
        )
    if incoming.get("parameters"):
        base["parameters"] = _merge_strings(
            base.get("parameters"), incoming.get("parameters"), limit=50, item_limit=120
        )
    if incoming.get("auth_hints"):
        base["auth_hints"] = _merge_strings(
            base.get("auth_hints"), incoming.get("auth_hints"), limit=10, item_limit=60
        )
    if incoming.get("surface"):
        base["surface"] = _merge_surface(base.get("surface"), incoming["surface"])
    if incoming.get("evidence_refs"):
        base["evidence_refs"] = _merge_strings(
            base.get("evidence_refs"),
            incoming.get("evidence_refs"),
            limit=MAX_EVIDENCE_REFS,
            item_limit=500,
        )
    return base


def _merge_surface(existing: Any, incoming: Any) -> dict:
    base = copy.deepcopy(existing) if isinstance(existing, dict) else {}
    incoming = incoming if isinstance(incoming, dict) else {}
    for key in ("query_parameters", "links", "scripts", "js_routes", "auth_hints"):
        if incoming.get(key):
            base[key] = _merge_strings(
                base.get(key),
                incoming.get(key),
                limit=40 if key != "auth_hints" else 10,
                item_limit=1000 if key in ("links", "scripts") else 200,
            )
    if incoming.get("forms"):
        forms: list[dict] = []
        for form in [*(base.get("forms") or []), *(incoming.get("forms") or [])]:
            if not isinstance(form, dict):
                continue
            clean = {
                "method": scalar_text(form.get("method") or "GET", 16).upper() or "GET",
            }
            if form.get("action"):
                clean["action"] = scalar_text(form.get("action"), 1000)
            inputs: list[dict] = []
            for raw_input in form.get("inputs") or []:
                if not isinstance(raw_input, dict):
                    continue
                name = scalar_text(raw_input.get("name"), 80)
                if not name:
                    continue
                entry = {"name": name}
                if raw_input.get("type"):
                    entry["type"] = scalar_text(raw_input.get("type"), 40).lower()
                if entry not in inputs and len(inputs) < 40:
                    inputs.append(entry)
            if inputs:
                clean["inputs"] = inputs
            if clean not in forms and len(forms) < 20:
                forms.append(clean)
        if forms:
            base["forms"] = forms
    return base


def _observation_parameter_names(facts: dict) -> list[str]:
    names = string_list(facts.get("parameter_names"), limit=50, item_limit=120)
    surface = facts.get("surface") if isinstance(facts.get("surface"), dict) else {}
    for key in ("query_parameters",):
        for name in string_list(surface.get(key), limit=50, item_limit=120):
            if name not in names:
                names.append(name)
    for form in surface.get("forms") or []:
        if not isinstance(form, dict):
            continue
        for raw_input in form.get("inputs") or []:
            if isinstance(raw_input, dict):
                name = scalar_text(raw_input.get("name"), 120)
                if name and name not in names:
                    names.append(name)
    return names[:50]


def _scoped_evidence(evidence_refs: Any, extra: Any = None) -> list[str]:
    return _merge_strings(
        evidence_refs or extra,
        None,
        limit=MAX_EVIDENCE_REFS,
        item_limit=500,
    )


def merge_inventory_metadata(
    existing_metadata: Any,
    facts: Any,
    *,
    evidence_refs: Any = None,
    provenance: dict | None = None,
) -> dict:
    """Merge one observation's facts into derived target metadata.

    Pure/deterministic for the same input metadata and facts, and bounded
    throughout. Returns a new metadata object; does not mutate inputs.
    """
    base = copy.deepcopy(existing_metadata) if isinstance(existing_metadata, dict) else {}
    if not isinstance(facts, dict) or not facts:
        return base
    raw_inventory = base.get("inventory")
    raw_ports = raw_inventory.get("ports") if isinstance(raw_inventory, dict) else []
    ports: dict[tuple[str, int], dict] = {}
    for entry in raw_ports if isinstance(raw_ports, list) else []:
        if not isinstance(entry, dict):
            continue
        port = _int(entry.get("port"))
        if port is None or not 1 <= port <= 65535:
            continue
        protocol = scalar_text(entry.get("protocol") or "tcp", 8).lower()
        ports[(protocol, port)] = copy.deepcopy(entry)

    refs = string_list(evidence_refs, limit=MAX_EVIDENCE_REFS, item_limit=500)
    source = _source_ref(facts, provenance)
    record_type = scalar_text(facts.get("record_type"), 40).lower()

    def ensure_port(port: int, protocol: str = "tcp") -> dict:
        key = (protocol, port)
        entry = ports.get(key)
        if entry is None:
            entry = {
                "port": port,
                "protocol": protocol,
                "state": "open",
                "urls": [],
                "http": [],
                "technologies": [],
                "evidence_refs": [],
                "sources": [],
            }
            ports[key] = entry
        return entry

    def add_common(entry: dict, *, incoming_refs: list[str], incoming_source: dict) -> None:
        entry["evidence_refs"] = _merge_strings(
            entry.get("evidence_refs"), incoming_refs, limit=MAX_EVIDENCE_REFS, item_limit=500
        )
        entry["sources"] = _merge_source(entry.get("sources"), incoming_source)

    if record_type == "port":
        port = _int(facts.get("port"))
        if port is None or not 1 <= port <= 65535:
            return sanitize_data(base)
        protocol = scalar_text(facts.get("protocol") or "tcp", 8).lower() or "tcp"
        entry = ensure_port(port, protocol)
        state = scalar_text(facts.get("state") or "open", 24).lower()
        if state:
            entry["state"] = state
        service = facts.get("service") if isinstance(facts.get("service"), dict) else {}
        if service:
            existing_service = entry.get("service") if isinstance(entry.get("service"), dict) else {}
            clean_service = dict(existing_service)
            for field in _SERVICE_FIELDS:
                value = scalar_text(service.get(field), 160)
                if value:
                    clean_service[field] = value
            cpes = string_list(service.get("cpe"), limit=5, item_limit=200)
            if cpes:
                clean_service["cpe"] = _merge_strings(
                    existing_service.get("cpe"), cpes, limit=5, item_limit=200
                )
            if clean_service:
                entry["service"] = clean_service
            entry["technologies"] = _merge_technologies(
                entry.get("technologies"), _nmap_service_technologies(clean_service)
            )
        add_common(entry, incoming_refs=refs, incoming_source=source)

    elif record_type in ("http", "http_path"):
        url = scalar_text(facts.get("url"), 1000)
        if not url:
            scheme = scalar_text(facts.get("scheme"), 16).lower()
            host = scalar_text(facts.get("host") or facts.get("target"), 255)
            path = scalar_text(facts.get("path") or "/", 1000)
            if scheme and host:
                url = f"{scheme}://{host}{path}"
        if not url:
            return sanitize_data(base)
        parsed = urlparse(url)
        scheme = scalar_text(facts.get("scheme") or parsed.scheme, 16).lower()
        effective_port = _int(facts.get("port")) or parsed.port or (
            443 if scheme == "https" else 80
        )
        if not 1 <= effective_port <= 65535:
            return sanitize_data(base)
        entry = ensure_port(effective_port, "tcp")
        http_incoming: dict[str, Any] = {
            "url": url,
            "method": scalar_text(facts.get("method") or "GET", 16).upper() or "GET",
            "scheme": scheme,
            "host": scalar_text(facts.get("host") or parsed.hostname, 255).lower(),
            "port": effective_port,
            "path": scalar_text(facts.get("path") or parsed.path or "/", 1000),
            "evidence_refs": refs,
        }
        for key in ("title", "server", "content_type"):
            value = scalar_text(facts.get(key), 500 if key == "title" else 200)
            if value:
                http_incoming[key] = value
        if facts.get("status_code") is not None:
            http_incoming["status_code"] = _int(facts.get("status_code"))
        if facts.get("behavior"):
            http_incoming["behavior"] = scalar_text(facts.get("behavior"), 200)
        technologies = string_list(facts.get("technologies"), limit=30, item_limit=120)
        if technologies:
            http_incoming["technologies"] = technologies
        parameter_names = _observation_parameter_names(facts)
        if parameter_names:
            http_incoming["parameters"] = sorted(parameter_names)
        surface = facts.get("surface") if isinstance(facts.get("surface"), dict) else {}
        if surface:
            http_incoming["surface"] = _merge_surface({}, surface)
            hints = string_list(surface.get("auth_hints"), limit=10, item_limit=60)
            if hints and "auth_hints" not in http_incoming:
                http_incoming["auth_hints"] = hints
        existing_http = {
            item.get("url"): item
            for item in (entry.get("http") or [])
            if isinstance(item, dict) and item.get("url")
        }
        merged_http = _merge_http_entry(existing_http.get(url), http_incoming)
        existing_http[url] = merged_http
        entry["http"] = [
            existing_http[key] for key in sorted(existing_http)
        ][:MAX_HTTP_PER_PORT]
        entry["urls"] = _merge_strings(
            entry.get("urls"), [url], limit=MAX_URLS_PER_PORT, item_limit=1000
        )
        entry["technologies"] = _merge_technologies(
            entry.get("technologies"), _http_technology_entries(facts)
        )
        if not entry.get("state"):
            entry["state"] = "open"
        add_common(entry, incoming_refs=refs, incoming_source=source)

    # Finalize deterministic, bounded inventory.
    final_ports: list[dict] = []
    for key in sorted(ports, key=lambda item: (item[1], item[0])):
        entry = ports[key]
        entry["protocol"] = scalar_text(entry.get("protocol") or key[0], 8).lower()
        entry["port"] = key[1]
        entry["urls"] = _merge_strings(
            entry.get("urls"), None, limit=MAX_URLS_PER_PORT, item_limit=1000
        )
        entry["technologies"] = _merge_technologies(entry.get("technologies"), None)[
            :MAX_TECH_PER_PORT
        ]
        entry["evidence_refs"] = _merge_strings(
            entry.get("evidence_refs"), None, limit=MAX_EVIDENCE_REFS, item_limit=500
        )
        entry["sources"] = _merge_source(entry.get("sources"), {})
        http_entries = entry.get("http")
        if isinstance(http_entries, list):
            entry["http"] = sorted(
                [item for item in http_entries if isinstance(item, dict)],
                key=lambda item: scalar_text(item.get("url"), 1000),
            )[:MAX_HTTP_PER_PORT]
        final_ports.append(entry)
    final_ports = final_ports[:MAX_PORTS]

    global_tech: dict[tuple[str, str, str], dict] = {}
    for entry in final_ports:
        for tech in entry.get("technologies") or []:
            key = (
                tech["name"].lower(),
                tech.get("version", ""),
                tech["source"].lower(),
            )
            aggregate = global_tech.get(key)
            if aggregate is None:
                aggregate = {
                    "name": tech["name"],
                    "source": tech["source"],
                    "ports": [],
                }
                if tech.get("version"):
                    aggregate["version"] = tech["version"]
                global_tech[key] = aggregate
            if entry["port"] not in aggregate["ports"]:
                aggregate["ports"].append(entry["port"])
    technologies = sorted(
        global_tech.values(),
        key=lambda item: (
            item["name"].lower(),
            item.get("version", ""),
            item["source"].lower(),
        ),
    )[:MAX_GLOBAL_TECHNOLOGIES]
    for item in technologies:
        item["ports"] = sorted(item["ports"])

    base["inventory"] = {
        "schema_version": INVENTORY_SCHEMA_VERSION,
        "ports": final_ports,
        "technologies": technologies,
    }
    base["open_ports"] = sorted({entry["port"] for entry in final_ports})[:MAX_PORTS]

    if record_type in ("http", "http_path"):
        url = scalar_text(facts.get("url"), 1000)
        if url:
            base["observed_urls"] = _merge_strings(
                base.get("observed_urls"), [url], limit=MAX_TARGET_URLS, item_limit=1000
            )
        status = _int(facts.get("status_code"))
        if status is not None:
            base["last_status_code"] = status
        title = scalar_text(facts.get("title"), 300)
        if title and (status is None or 200 <= status < 300):
            base["title"] = title
    tech_hints = string_list(facts.get("technologies"), limit=30, item_limit=120)
    if tech_hints:
        base["technology_hints"] = _merge_strings(
            base.get("technology_hints"), tech_hints, limit=MAX_TECH_HINTS, item_limit=120
        )
    if refs:
        base["evidence_refs"] = _merge_strings(
            base.get("evidence_refs"), refs, limit=MAX_EVIDENCE_REFS, item_limit=500
        )
    return sanitize_data(base)


def merge_endpoint_metadata(
    existing_metadata: Any,
    facts: Any,
    *,
    evidence_refs: Any = None,
) -> dict:
    """Merge normalized observation facts into derived endpoint metadata."""
    base = copy.deepcopy(existing_metadata) if isinstance(existing_metadata, dict) else {}
    if not isinstance(facts, dict) or not facts:
        return base
    if "server" in base:
        base["server"] = scalar_text(base["server"], 200)
    record_type = scalar_text(facts.get("record_type"), 40).lower()
    if record_type not in ("http", "http_path"):
        return sanitize_data(base)

    for key in ("title", "observed_url", "content_type", "behavior"):
        source_key = "url" if key == "observed_url" else key
        value = scalar_text(facts.get(source_key), 1000 if key == "observed_url" else 300)
        if value:
            base[key] = value
    server = scalar_text(facts.get("server"), 200)
    if server:
        base["server"] = server
    if facts.get("status_code") is not None:
        base["status_code"] = _int(facts.get("status_code"))

    surface = facts.get("surface") if isinstance(facts.get("surface"), dict) else {}
    if surface:
        normalized_surface = _merge_surface({}, surface)
        for key in (
            "query_parameters",
            "forms",
            "links",
            "scripts",
            "js_routes",
            "auth_hints",
        ):
            if normalized_surface.get(key):
                base[key] = normalized_surface[key]
    parameter_names = _observation_parameter_names(facts)
    if parameter_names:
        base["parameter_names"] = sorted(parameter_names)

    refs = _merge_strings(
        evidence_refs if evidence_refs is not None else facts.get("evidence_refs"),
        None,
        limit=MAX_EVIDENCE_REFS,
        item_limit=500,
    )
    if refs:
        base["evidence_refs"] = _merge_strings(
            base.get("evidence_refs"), refs, limit=MAX_EVIDENCE_REFS, item_limit=500
        )
    return sanitize_data(base)


def bound_inventory(
    value: Any,
    *,
    max_ports: int = 50,
    max_http: int = 25,
    max_tech: int = 50,
    max_urls: int = 25,
    max_evidence: int = 10,
    string_limit: int = 1000,
) -> dict:
    """Return a compact, JSON-safe copy of inventory for prompts/task context."""
    if not isinstance(value, dict):
        return {}
    ports: list[dict] = []
    for entry in (value.get("ports") or [])[:max_ports]:
        if not isinstance(entry, dict):
            continue
        port = _int(entry.get("port"))
        if port is None:
            continue
        clean: dict[str, Any] = {
            "port": port,
            "protocol": scalar_text(entry.get("protocol") or "tcp", 8).lower(),
            "state": scalar_text(entry.get("state") or "open", 24).lower(),
        }
        service = entry.get("service")
        if isinstance(service, dict):
            clean_service = {}
            for field in _SERVICE_FIELDS:
                value_text = scalar_text(service.get(field), 160)
                if value_text:
                    clean_service[field] = value_text
            cpes = string_list(service.get("cpe"), limit=5, item_limit=200)
            if cpes:
                clean_service["cpe"] = cpes
            if clean_service:
                clean["service"] = clean_service
        techs = []
        for tech in (entry.get("technologies") or [])[:max_tech]:
            if not isinstance(tech, dict):
                continue
            clean_tech = _technology_entry(
                tech.get("name"), tech.get("version"), tech.get("source") or "observation"
            )
            if clean_tech and clean_tech not in techs:
                techs.append(clean_tech)
        if techs:
            clean["technologies"] = techs
        urls = string_list(entry.get("urls"), limit=max_urls, item_limit=string_limit)
        if urls:
            clean["urls"] = urls
        http_entries = []
        for item in (entry.get("http") or [])[:max_http]:
            if not isinstance(item, dict):
                continue
            clean_item: dict[str, Any] = {}
            for key in (
                "url",
                "method",
                "scheme",
                "host",
                "path",
                "title",
                "server",
                "content_type",
                "behavior",
            ):
                text = scalar_text(item.get(key), string_limit)
                if text:
                    clean_item[key] = text
            for key in ("port", "status_code"):
                if item.get(key) is not None and _int(item.get(key)) is not None:
                    clean_item[key] = _int(item.get(key))
            for key in ("technologies", "parameters", "auth_hints"):
                values = string_list(item.get(key), limit=30, item_limit=200)
                if values:
                    clean_item[key] = values
            if isinstance(item.get("surface"), dict):
                clean_item["surface"] = _merge_surface({}, item["surface"])
            refs = string_list(
                item.get("evidence_refs"), limit=max_evidence, item_limit=500
            )
            if refs:
                clean_item["evidence_refs"] = refs
            if clean_item:
                http_entries.append(clean_item)
        if http_entries:
            clean["http"] = http_entries
        if isinstance(entry.get("tls"), dict):
            tls = {}
            for key, item in entry["tls"].items():
                if key in (
                    "tls_version",
                    "protocol",
                    "cipher",
                    "subject",
                    "issuer",
                    "not_before",
                    "not_after",
                    "fingerprint_sha256",
                ):
                    text = scalar_text(item, 300)
                    if text:
                        tls[key] = text
            if tls:
                clean["tls"] = tls
        refs = string_list(
            entry.get("evidence_refs"), limit=max_evidence, item_limit=500
        )
        if refs:
            clean["evidence_refs"] = refs
        ports.append(clean)

    technologies = []
    for tech in (value.get("technologies") or [])[:max_tech]:
        if not isinstance(tech, dict):
            continue
        clean_tech = _technology_entry(
            tech.get("name"), tech.get("version"), tech.get("source") or "observation"
        )
        if not clean_tech:
            continue
        if "ports" in tech:
            clean_tech["ports"] = sorted(
                {
                    port
                    for port in (_int(item) for item in (tech.get("ports") or []))
                    if port is not None
                }
            )[:max_ports]
        technologies.append(clean_tech)

    result: dict[str, Any] = {"schema_version": INVENTORY_SCHEMA_VERSION}
    if ports:
        result["ports"] = ports
    if technologies:
        result["technologies"] = technologies
    return sanitize_data(result)


def bound_target_metadata(metadata: Any) -> dict:
    """Return allowlisted, bounded target metadata for agent context."""
    if not isinstance(metadata, dict):
        return {}
    result: dict[str, Any] = {}
    open_ports = metadata.get("open_ports")
    if isinstance(open_ports, list):
        ports: list[Any] = []
        for item in open_ports[:MAX_PORTS]:
            if isinstance(item, dict):
                port = _int(item.get("port"))
                if port is not None:
                    entry: dict[str, Any] = {
                        "port": port,
                        "protocol": scalar_text(item.get("protocol") or "tcp", 8).lower(),
                        "state": scalar_text(item.get("state") or "open", 24).lower(),
                    }
                    service = scalar_text(item.get("service"), 160)
                    if service:
                        entry["service"] = service
                    if item.get("product"):
                        entry["product"] = scalar_text(item.get("product"), 160)
                    if item.get("version"):
                        entry["version"] = scalar_text(item.get("version"), 80)
                    ports.append(entry)
            elif _int(item) is not None:
                ports.append(_int(item))
        if ports:
            result["open_ports"] = ports[:MAX_PORTS]
    observed_urls = string_list(
        metadata.get("observed_urls"), limit=50, item_limit=1000
    )
    if observed_urls:
        result["observed_urls"] = observed_urls
    tech_hints = string_list(
        metadata.get("technology_hints"), limit=MAX_TECH_HINTS, item_limit=120
    )
    if tech_hints:
        result["technology_hints"] = tech_hints
    for key, limit in (("title", 300), ("description", 1000)):
        text = scalar_text(metadata.get(key), limit)
        if text:
            result[key] = text
    if metadata.get("last_status_code") is not None:
        status = _int(metadata.get("last_status_code"))
        if status is not None:
            result["last_status_code"] = status
    inventory = bound_inventory(metadata.get("inventory"))
    if inventory.get("ports") or inventory.get("technologies"):
        result["inventory"] = inventory
    refs = string_list(metadata.get("evidence_refs"), limit=MAX_EVIDENCE_REFS, item_limit=500)
    if refs:
        result["evidence_refs"] = refs
    return sanitize_data(result)


def bound_endpoint_metadata(metadata: Any) -> dict:
    """Return allowlisted, bounded endpoint metadata for agent context."""
    if not isinstance(metadata, dict):
        return {}
    result: dict[str, Any] = {}
    for key, limit in (
        ("title", 300),
        ("observed_url", 1000),
        ("server", 200),
        ("content_type", 200),
        ("behavior", 200),
    ):
        text = scalar_text(metadata.get(key), limit)
        if text:
            result[key] = text
    if metadata.get("status_code") is not None:
        status = _int(metadata.get("status_code"))
        if status is not None:
            result["status_code"] = status
    for key, limit in (
        ("query_parameters", 30),
        ("auth_hints", 10),
        ("parameter_names", 50),
        ("links", 40),
        ("scripts", 30),
        ("js_routes", 30),
    ):
        values = string_list(
            metadata.get(key),
            limit=limit,
            item_limit=1000 if key in ("links", "scripts") else 200,
        )
        if values:
            result[key] = values
    if metadata.get("forms"):
        surface = _merge_surface({}, {"forms": metadata.get("forms")})
        if surface.get("forms"):
            result["forms"] = surface["forms"]
    refs = string_list(
        metadata.get("evidence_refs"), limit=MAX_EVIDENCE_REFS, item_limit=500
    )
    if refs:
        result["evidence_refs"] = refs
    return sanitize_data(result)
