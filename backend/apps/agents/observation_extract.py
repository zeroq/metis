"""Deterministic extraction of actionable facts from persisted observations.

Observations are untrusted data. This module turns raw normalized tool records
(or ``observation.created`` event payloads) into a compact, bounded, JSON-safe
fact object that downstream agents can consume without ingesting full headers,
cookies, or evidence bodies. Missing facts are omitted; no conclusion or
severity is invented here.
"""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import parse_qsl, urlparse

from apps.events.sanitize import sanitize_data, sanitize_text

EXTRACTOR_VERSION = "1.0.0"

_MAX_TEXT = 300
_MAX_LIST = 20
_MAX_HEADER_VALUE = 200

_SAFE_RESPONSE_HEADERS = (
    "content-type",
    "location",
    "server",
    "x-powered-by",
    "www-authenticate",
    "allow",
    "access-control-allow-origin",
    "content-security-policy",
    "strict-transport-security",
    "x-content-type-options",
    "x-frame-options",
    "referrer-policy",
    "permissions-policy",
)

_TLS_FIELDS = (
    "tls_version",
    "protocol",
    "cipher",
    "subject",
    "issuer",
    "subject_cn",
    "issuer_cn",
    "subject_an",
    "sans",
    "not_before",
    "not_after",
    "fingerprint_sha256",
)


def _text(value: Any, limit: int = _MAX_TEXT) -> str:
    if value is None or value == "":
        return ""
    cleaned = sanitize_text(str(value).strip(), max_length=limit)
    return cleaned


def _string_list(value: Any, *, limit: int = _MAX_LIST, item_limit: int = 160) -> list[str]:
    if isinstance(value, str):
        if value.strip()[:1] == "[":
            try:
                decoded = json.loads(value)
            except (json.JSONDecodeError, ValueError):
                decoded = None
            if isinstance(decoded, list):
                value = decoded
        if isinstance(value, str):
            value = [value]
    if not isinstance(value, (list, tuple)):
        return []
    result: list[str] = []
    for item in value:
        if item is None:
            continue
        text = _text(item, item_limit)
        if text and text not in result:
            result.append(text)
        if len(result) >= limit:
            break
    return result


def _int(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _dict(value: Any) -> dict:
    return value if isinstance(value, dict) else {}


def _split_payload(payload: Any) -> tuple[dict, dict]:
    """Return (observation, outer) for event payloads or normalized records."""
    if not isinstance(payload, dict):
        return {}, {}
    nested = payload.get("observation")
    if isinstance(nested, dict):
        return nested, payload
    return payload, payload


def _header_text(value: Any) -> str:
    if isinstance(value, (list, tuple)):
        for item in value:
            text = _header_text(item)
            if text:
                return text
        return ""
    if isinstance(value, dict):
        return _header_text(value.get("value", value.get("values")))
    if isinstance(value, str) and value[:1] in ("[", "{"):
        try:
            decoded = json.loads(value)
        except (json.JSONDecodeError, ValueError):
            decoded = None
        if isinstance(decoded, (list, dict)):
            return _header_text(decoded)
    if value is None or isinstance(value, bool):
        return ""
    return _text(value, _MAX_HEADER_VALUE)


def _safe_headers(value: Any) -> dict:
    if not isinstance(value, dict):
        return {}
    normalized = {str(key).lower(): item for key, item in value.items()}
    headers: dict[str, str] = {}
    for name in _SAFE_RESPONSE_HEADERS:
        if name not in normalized:
            continue
        text = _header_text(normalized[name])
        if text:
            headers[name] = text
    return headers


def _extract_tls(value: Any) -> dict:
    if isinstance(value, bool):
        return {"enabled": value}
    data = _dict(value)
    if not data:
        return {}
    tls: dict[str, Any] = {}
    for key in _TLS_FIELDS:
        item = data.get(key)
        if item is None or item == "":
            continue
        if isinstance(item, (list, tuple)):
            cleaned = _string_list(item, limit=30, item_limit=200)
            if cleaned:
                tls[key] = cleaned
        else:
            text = _header_text(item)[:_MAX_TEXT]
            if text:
                tls[key] = text
    if not tls and data.get("enabled") is True:
        tls["enabled"] = True
    return tls


def _extract_service(value: Any) -> dict:
    data = _dict(value)
    service: dict[str, str] = {}
    for key in ("name", "product", "version", "extrainfo", "tunnel", "method"):
        item = data.get(key)
        if item is None or item == "":
            continue
        text = _header_text(item)[:160]
        if text:
            service[key] = text
    if "cpe" in data:
        cpes = _string_list(data.get("cpe"), limit=5, item_limit=200)
        if cpes:
            service["cpe"] = cpes
    return service


def _infer_record_type(observation: dict, outer: dict) -> str:
    record_type = observation.get("record_type") or outer.get("record_type")
    if isinstance(record_type, str) and record_type.strip():
        return record_type.strip().lower()[:40]
    if "certificate" in observation or "tls_version" in observation:
        return "tls"
    if "query_type" in observation or (
        "name" in observation and "value" in observation and "port" not in observation
    ):
        return "dns"
    if "subdomain" in observation:
        return "subdomain"
    if "port" in observation and ("service" in observation or "state" in observation):
        return "port"
    if observation.get("parent_url"):
        return "http_path"
    if observation.get("url") or "status_code" in observation:
        return "http"
    return "unknown"


_MAX_SURFACE_FORMS = 20
_MAX_SURFACE_INPUTS = 40
_MAX_SURFACE_LINKS = 40
_MAX_SURFACE_SCRIPTS = 30
_MAX_SURFACE_ROUTES = 30
_MAX_SURFACE_PARAMS = 30
_MAX_SURFACE_HINTS = 10


def _extract_surface(observation: dict) -> tuple[dict, list[str]]:
    """Extract bounded page-level surface facts from an observation payload."""
    raw = observation.get("surface")
    if not isinstance(raw, dict):
        raw = observation
    surface: dict[str, Any] = {}
    param_names: list[str] = []

    def add_params(values: Any, limit: int = _MAX_SURFACE_PARAMS) -> list[str]:
        if isinstance(values, str):
            values = [values]
        if not isinstance(values, list):
            return []
        result: list[str] = []
        for value in values:
            name = _text(value, 120)
            if name and name not in result:
                result.append(name)
            if len(result) >= limit:
                break
        return result

    query_parameters = add_params(raw.get("query_parameters"))
    if query_parameters:
        surface["query_parameters"] = query_parameters
        for name in query_parameters:
            if name not in param_names:
                param_names.append(name)

    forms: list[dict] = []
    raw_forms = raw.get("forms")
    if isinstance(raw_forms, list):
        for raw_form in raw_forms[:_MAX_SURFACE_FORMS * 2]:
            if len(forms) >= _MAX_SURFACE_FORMS:
                break
            if not isinstance(raw_form, dict):
                continue
            form: dict[str, Any] = {
                "method": (_text(raw_form.get("method") or "GET", 16).upper() or "GET")
            }
            action = _text(raw_form.get("action"), 1000)
            if action:
                form["action"] = action
            inputs: list[dict] = []
            raw_inputs = raw_form.get("inputs") or raw_form.get("fields") or []
            if isinstance(raw_inputs, list):
                for raw_input in raw_inputs[:_MAX_SURFACE_INPUTS * 2]:
                    if len(inputs) >= _MAX_SURFACE_INPUTS:
                        break
                    if isinstance(raw_input, dict):
                        name = _text(raw_input.get("name") or raw_input.get("id"), 80)
                        input_type = _text(raw_input.get("type"), 40).lower()
                    else:
                        name = _text(raw_input, 80)
                        input_type = ""
                    if not name:
                        continue
                    # Values/defaults are never copied into facts.
                    entry: dict[str, str] = {"name": name}
                    if input_type:
                        entry["type"] = input_type
                    if entry not in inputs:
                        inputs.append(entry)
                    if name not in param_names:
                        param_names.append(name)
            if inputs:
                form["inputs"] = inputs
            if form not in forms:
                forms.append(form)
    if forms:
        surface["forms"] = forms

    for key, limit, item_limit in (
        ("links", _MAX_SURFACE_LINKS, 1000),
        ("scripts", _MAX_SURFACE_SCRIPTS, 1000),
        ("js_routes", _MAX_SURFACE_ROUTES, 200),
    ):
        values = _string_list(raw.get(key), limit=limit, item_limit=item_limit)
        if values:
            surface[key] = values
    hints = [
        hint.lower()
        for hint in _string_list(raw.get("auth_hints"), limit=_MAX_SURFACE_HINTS, item_limit=60)
    ]
    hints = [hint for hint in hints if hint and hint.replace("_", "").isalnum()]
    if hints:
        surface["auth_hints"] = hints

    surface_keys = (
        "query_parameters",
        "forms",
        "links",
        "scripts",
        "js_routes",
        "auth_hints",
    )
    surface = {key: surface[key] for key in surface_keys if key in surface}
    return surface, param_names[:_MAX_SURFACE_PARAMS * 2]


def extract_observation_facts(payload: Any) -> dict:
    """Extract bounded, structured facts from an observation payload.

    The result is safe to inject into agent context as untrusted data: it has
    no raw response bodies or cookies and is length-limited throughout.
    """
    observation, outer = _split_payload(payload)
    if not isinstance(payload, dict) and not observation:
        return {}
    source = observation or outer
    record_type = _infer_record_type(observation, outer)
    summary = _text(
        outer.get("summary") or observation.get("summary") or "",
        500,
    )
    facts: dict[str, Any] = {
        "schema_version": 1,
        "extractor_version": EXTRACTOR_VERSION,
        "record_type": record_type,
    }
    if summary:
        facts["summary"] = summary

    target = (
        observation.get("target")
        or observation.get("host")
        or (source.get("hostname") if source else "")
    )
    if target:
        target_text = _text(target, 255)
        if target_text:
            facts["target"] = target_text

    provenance = _dict(outer.get("provenance") or observation.get("provenance"))
    if provenance:
        source_facts = {
            key: _text(provenance.get(key), 160)
            for key in (
                "tool_id",
                "tool_version",
                "parser_version",
                "invocation_id",
                "agent_id",
                "agent_run_id",
                "task_id",
            )
            if _text(provenance.get(key), 160)
        }
        if source_facts:
            facts["source"] = source_facts

    if record_type == "port":
        for key in ("port", "protocol", "state"):
            if key in observation:
                value = _int(observation.get(key)) if key == "port" else _text(observation.get(key), 40)
                if value is not None and value != "":
                    facts[key] = value
        service = _extract_service(observation.get("service"))
        if service:
            facts["service"] = service
    elif record_type in ("http", "http_path"):
        url = _text(observation.get("url"), 1000)
        if url:
            facts["url"] = url
        method = _text(observation.get("method"), 16).upper()
        if method:
            facts["method"] = method
        for key in ("scheme", "host", "path"):
            value = _text(observation.get(key), 1000 if key == "path" else 255)
            if value:
                facts[key] = value
        port = _int(observation.get("port"))
        if port is not None:
            facts["port"] = port
        status_code = _int(observation.get("status_code"))
        if status_code is not None:
            facts["status_code"] = status_code
        title = _text(observation.get("title"), 300)
        if title:
            facts["title"] = title
        server = _header_text(observation.get("server"))[:200]
        headers = _safe_headers(observation.get("headers"))
        if not server and headers.get("server"):
            server = headers["server"]
        if server:
            facts["server"] = server
        technologies = _string_list(
            observation.get("technologies") or observation.get("technology_hints"),
            limit=20,
            item_limit=120,
        )
        if technologies:
            facts["technologies"] = technologies
        content_type = _header_text(
            observation.get("content_type") or headers.get("content-type")
        )[:200]
        if content_type:
            facts["content_type"] = content_type
        location = _text(
            observation.get("location") or headers.get("location"),
            1000,
        )
        if location:
            facts["location"] = location
        redirect_chain = _string_list(
            observation.get("redirect_chain"), limit=5, item_limit=1000
        )
        if redirect_chain:
            facts["redirect_chain"] = redirect_chain
        if headers:
            facts["headers"] = headers
        tls = _extract_tls(observation.get("tls"))
        if tls:
            facts["tls"] = tls
        parameters = _dict(observation.get("parameters"))
        parameter_names = _string_list(
            list(parameters.keys()), limit=40, item_limit=120
        )
        parsed_url = urlparse(url) if url else None
        if parsed_url is not None and parsed_url.query:
            for name, _value in parse_qsl(parsed_url.query, keep_blank_values=True):
                clean_name = _text(name, 120)
                if clean_name and clean_name not in parameter_names:
                    parameter_names.append(clean_name)
        surface, surface_param_names = _extract_surface(observation)
        for name in surface_param_names:
            if name not in parameter_names:
                parameter_names.append(name)
        if parameter_names:
            facts["parameter_names"] = parameter_names[:50]
        if surface:
            facts["surface"] = surface
        for key in ("auth_context", "behavior"):
            value = _text(observation.get(key), 200)
            if value:
                facts[key] = value
        parent_url = _text(observation.get("parent_url"), 1000)
        if parent_url:
            facts["parent_url"] = parent_url
    elif record_type == "tls":
        host = _text(observation.get("host"), 255)
        if host:
            facts["host"] = host
        port = _int(observation.get("port"))
        if port is not None:
            facts["port"] = port
        for key in ("tls_version", "protocol", "cipher"):
            value = _text(observation.get(key), 120)
            if value:
                facts[key] = value
        certificate = _dict(observation.get("certificate"))
        if certificate:
            cert_facts: dict[str, Any] = {}
            for key in (
                "subject",
                "issuer",
                "serial",
                "not_before",
                "not_after",
                "valid_from",
                "valid_to",
                "fingerprint_sha256",
            ):
                value = _text(certificate.get(key), 300)
                if value:
                    cert_facts[key] = value
            sans = _string_list(
                certificate.get("sans")
                or certificate.get("san")
                or certificate.get("dns_names"),
                limit=50,
                item_limit=200,
            )
            if sans:
                cert_facts["sans"] = sans
            if cert_facts:
                facts["certificate"] = cert_facts
    elif record_type == "dns":
        for key, limit in (
            ("name", 255),
            ("query_type", 20),
            ("value", 500),
            ("host", 255),
        ):
            value = _text(observation.get(key), limit)
            if value:
                facts[key] = value
    elif record_type == "subdomain":
        for key, limit in (("host", 255), ("subdomain", 255), ("source", 120)):
            value = _text(observation.get(key), limit)
            if value:
                facts[key] = value
    else:
        for key in ("url", "host", "port", "status_code"):
            value = observation.get(key)
            if value is not None and value != "":
                facts[key] = _int(value) if key in ("port", "status_code") and _int(value) is not None else _text(value, 500)

    return sanitize_data(facts)
