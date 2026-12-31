"""Target/endpoint normalization, deduplication, and audit services."""

import hashlib
import ipaddress
import json
import uuid
from urllib.parse import urlparse, urlunparse

from apps.engagements.audit import record_audit_event
from apps.engagements.models import EngagementAuditEvent
from apps.events.sanitize import sanitize_data
from apps.events.services import record_event
from apps.tasks.models import Task
from django.db import transaction
from django.utils import timezone
from rest_framework.exceptions import ValidationError

from .auth import (
    ANONYMOUS_AUTH_CONTEXT,
    legacy_auth_context_aliases,
    normalize_auth_context,
)
from .classification import classify_endpoint
from .models import Endpoint, Target

_UNSAFE_CHARS = ("\n", "\r", "\x00")


def _reject_unsafe(value: str, field: str) -> str:
    if not isinstance(value, str):
        raise ValidationError({field: "Must be a string."})
    clean = value.strip()
    if not clean:
        raise ValidationError({field: "This field is required."})
    if any(char in clean for char in _UNSAFE_CHARS):
        raise ValidationError({field: "Contains unsafe control characters."})
    if len(clean) > 500:
        raise ValidationError({field: "Must be at most 500 characters."})
    return clean


def normalize_target_identifier(kind: str, identifier: str) -> str:
    raw = _reject_unsafe(identifier, "identifier")
    if kind == Target.Kind.DOMAIN:
        value = raw.lower().rstrip(".")
        if "://" in value or "/" in value or " " in value or not value:
            raise ValidationError(
                {"identifier": "Domain targets must be a bare hostname."}
            )
        return value
    if kind == Target.Kind.IP:
        try:
            return str(ipaddress.ip_address(raw))
        except ValueError as exc:
            raise ValidationError({"identifier": "Invalid IP address."}) from exc
    if kind == Target.Kind.CIDR:
        try:
            return str(ipaddress.ip_network(raw, strict=False))
        except ValueError as exc:
            raise ValidationError({"identifier": "Invalid CIDR network."}) from exc
    if kind == Target.Kind.URL:
        parsed = urlparse(raw)
        if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
            raise ValidationError(
                {"identifier": "URL targets require http(s)://host."}
            )
        host = parsed.hostname.lower()
        port = parsed.port
        default_port = (parsed.scheme.lower() == "http" and port == 80) or (
            parsed.scheme.lower() == "https" and port == 443
        )
        netloc = host if (port is None or default_port) else f"{host}:{port}"
        path = parsed.path or "/"
        return urlunparse(
            (parsed.scheme.lower(), netloc, path, parsed.params, parsed.query, "")
        )
    raise ValidationError({"kind": "Unsupported target kind."})


def _endpoint_identity_key(
    *,
    target_id: str,
    method: str,
    scheme: str,
    host: str,
    port: int | None,
    path: str,
    auth_context: str,
    parameter_shape: list,
    behavior: str,
) -> str:
    identity = {
        "target_id": str(target_id),
        "method": method,
        "scheme": scheme,
        "host": host,
        "port": port,
        "path": path,
        "auth_context": auth_context,
        "parameter_shape": parameter_shape,
        "behavior": behavior,
    }
    return hashlib.sha256(
        json.dumps(identity, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def endpoint_normalized_keys(
    *,
    target_id,
    normalized: dict,
    legacy_aliases: bool = True,
) -> list[str]:
    """Return canonical normalized key followed by legacy alias keys (#86)."""
    canonical_auth = normalized["auth_context"]
    keys = [
        _endpoint_identity_key(
            target_id=str(target_id),
            method=normalized["method"],
            scheme=normalized["scheme"],
            host=normalized["host"],
            port=normalized["port"],
            path=normalized["path"],
            auth_context=canonical_auth,
            parameter_shape=normalized["parameter_shape"],
            behavior=normalized["behavior"],
        )
    ]
    if legacy_aliases and canonical_auth == ANONYMOUS_AUTH_CONTEXT:
        for alias in legacy_auth_context_aliases(canonical_auth):
            if alias == canonical_auth:
                continue
            key = _endpoint_identity_key(
                target_id=str(target_id),
                method=normalized["method"],
                scheme=normalized["scheme"],
                host=normalized["host"],
                port=normalized["port"],
                path=normalized["path"],
                auth_context=alias,
                parameter_shape=normalized["parameter_shape"],
                behavior=normalized["behavior"],
            )
            if key not in keys:
                keys.append(key)
    return keys


def find_endpoint_for_identity(
    *,
    engagement,
    target,
    normalized: dict,
) -> Endpoint | None:
    keys = endpoint_normalized_keys(target_id=target.id, normalized=normalized)
    existing = Endpoint.objects.filter(
        engagement=engagement, target=target, normalized_key=keys[0]
    ).first()
    if existing is not None or len(keys) == 1:
        return existing
    return (
        Endpoint.objects.filter(
            engagement=engagement,
            target=target,
            normalized_key__in=keys[1:],
        )
        .order_by("created_at", "id")
        .first()
    )


def normalize_endpoint(
    *,
    target: Target,
    method: str,
    scheme: str = "",
    host: str = "",
    port: int | None = None,
    path: str = "/",
    auth_context: str = "",
    parameters: dict | None = None,
    behavior: str = "",
) -> tuple[dict, str, list]:
    method_value = _reject_unsafe(method, "method").upper()
    if len(method_value) > 16:
        raise ValidationError({"method": "Invalid HTTP method."})
    scheme_value = (scheme or "").strip().lower()
    if scheme_value and scheme_value not in ("http", "https"):
        raise ValidationError({"scheme": "Scheme must be http or https."})
    host_value = (host or "").strip().lower().rstrip(".")
    if host_value and ("/" in host_value or " " in host_value):
        raise ValidationError({"host": "Host must be a bare hostname."})
    if port is not None and not 1 <= int(port) <= 65535:
        raise ValidationError({"port": "Port must be between 1 and 65535."})
    path_value = (path or "/").strip()
    if not path_value.startswith("/"):
        path_value = f"/{path_value}"
    if any(char in path_value for char in _UNSAFE_CHARS):
        raise ValidationError({"path": "Contains unsafe control characters."})
    auth_value = normalize_auth_context(auth_context)
    if parameters is None:
        parameters = {}
    if not isinstance(parameters, dict):
        raise ValidationError({"parameters": "Parameters must be a JSON object."})
    if not isinstance(behavior, str):
        raise ValidationError({"behavior": "Must be a string."})
    behavior_value = behavior.strip()[:200]
    shape = sorted(str(key) for key in parameters)
    normalized_key = _endpoint_identity_key(
        target_id=str(target.id),
        method=method_value,
        scheme=scheme_value,
        host=host_value,
        port=int(port) if port is not None else None,
        path=path_value,
        auth_context=auth_value,
        parameter_shape=shape,
        behavior=behavior_value,
    )
    return (
        {
            "method": method_value,
            "scheme": scheme_value,
            "host": host_value,
            "port": int(port) if port is not None else None,
            "path": path_value,
            "auth_context": auth_value,
            "parameters": parameters,
            "parameter_shape": shape,
            "behavior": behavior_value,
        },
        normalized_key,
        shape,
    )


def _resolve_tasks(engagement, task_ids) -> list[Task]:
    ids = list(task_ids or [])
    if not ids:
        return []
    tasks = list(Task.objects.filter(id__in=ids, engagement=engagement))
    if len(tasks) != len(set(ids)):
        raise ValidationError(
            {"task_ids": "All linked tasks must belong to this engagement."}
        )
    return tasks


def _safe_json_object(value, field: str) -> dict:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ValidationError({field: "Must be a JSON object."})
    return value


def _provenance_entry(*, source: str, actor, task_id=None, agent_run_id=None, extra=None) -> dict:
    entry = {
        "source": (source or "manual").strip()[:80],
        "actor": actor.get_username()
        if getattr(actor, "is_authenticated", False)
        else None,
        "task_id": str(task_id) if task_id else None,
        "agent_run_id": str(agent_run_id) if agent_run_id else None,
        "discovered_at": timezone.now().isoformat(),
    }
    if extra:
        entry["details"] = extra
    return entry


def _get_existing_target(engagement, kind: str, identifier: str):
    return Target.objects.filter(
        engagement=engagement, kind=kind, identifier=identifier
    ).first()


def discover_target(*, engagement, actor, data: dict) -> tuple[Target, bool]:
    kind = data.get("kind")
    if kind not in Target.Kind.values:
        raise ValidationError({"kind": "Unsupported target kind."})
    identifier = normalize_target_identifier(kind, data.get("identifier", ""))
    metadata = _safe_json_object(data.get("metadata"), "metadata")
    tasks = _resolve_tasks(engagement, data.get("task_ids"))
    source = (data.get("discovery_source") or "").strip()[:80]
    confidence = data.get("confidence") or Target.Confidence.MEDIUM
    validation_status = data.get("validation_status") or Target.ValidationStatus.UNVALIDATED
    if confidence not in Target.Confidence.values:
        raise ValidationError({"confidence": "Invalid confidence."})
    if validation_status not in Target.ValidationStatus.values:
        raise ValidationError({"validation_status": "Invalid validation status."})

    existing = _get_existing_target(engagement, kind, identifier)
    now = timezone.now()
    provenance_extra = {"identifier": identifier, "kind": kind}
    if isinstance(data.get("observation_provenance"), dict):
        provenance_extra["observation"] = sanitize_data(
            data["observation_provenance"]
        )
    entry = _provenance_entry(
        source=source or "manual",
        actor=actor,
        task_id=data.get("source_task_id"),
        agent_run_id=data.get("source_agent_run_id"),
        extra=provenance_extra,
    )
    if existing is not None:
        provenance = list(existing.provenance or [])
        provenance.append(entry)
        existing.provenance = provenance
        existing.last_seen_at = now
        if "name" in data and not existing.name and data.get("name"):
            existing.name = str(data["name"]).strip()[:200]
        if "description" in data and not existing.description and data.get("description"):
            existing.description = str(data["description"])
        if metadata:
            existing.metadata = {**(existing.metadata or {}), **metadata}
        update_fields = [
            "provenance",
            "last_seen_at",
            "name",
            "description",
            "metadata",
            "updated_at",
        ]
        existing.save(update_fields=update_fields)
        if tasks:
            existing.tasks.add(*tasks)
        return existing, False

    correlation_id = str(uuid.uuid4())
    target = Target(
        id=uuid.uuid4(),
        engagement=engagement,
        kind=kind,
        identifier=identifier,
        name=(data.get("name") or "").strip()[:200],
        description=data.get("description") or "",
        metadata=metadata,
        discovery_source=source,
        discovered_by=actor if getattr(actor, "is_authenticated", False) else None,
        confidence=confidence,
        validation_status=validation_status,
        provenance=[entry],
        source_task_id=data.get("source_task_id"),
        source_agent_run_id=data.get("source_agent_run_id"),
    )
    with transaction.atomic():
        target.save()
        if tasks:
            target.tasks.set(tasks)
        details = _target_snapshot(target)
        summary = f"Discovered target {target.kind}:{target.identifier}."
        record_audit_event(
            engagement=engagement,
            actor=actor,
            action=EngagementAuditEvent.Action.TARGET_DISCOVERED,
            target_type="target",
            target_id=str(target.id),
            summary=summary,
            details={"target": details},
            correlation_id=correlation_id,
        )
        record_event(
            engagement=engagement,
            event_type="target.discovered",
            actor=actor,
            payload={
                **details,
                "target_id": str(target.id),
                "summary": summary,
            },
            correlation_id=correlation_id,
            task_id=target.source_task_id,
            agent_run_id=target.source_agent_run_id,
        )
    return target, True


def _target_snapshot(target: Target) -> dict:
    return {
        "id": str(target.id),
        "kind": target.kind,
        "identifier": target.identifier,
        "name": target.name,
        "description": target.description,
        "metadata": target.metadata,
        "discovery_source": target.discovery_source,
        "confidence": target.confidence,
        "validation_status": target.validation_status,
        "provenance": target.provenance,
        "task_ids": sorted(
            str(task_id) for task_id in target.tasks.values_list("id", flat=True)
        ),
    }


def update_target(*, target: Target, actor, changes: dict) -> Target:
    updates = dict(changes)
    if "kind" in updates or "identifier" in updates:
        raise ValidationError(
            {"identifier": "Target identity cannot be changed; create a new target instead."}
        )
    task_ids = updates.pop("task_ids", None)
    allowed = {
        "name",
        "description",
        "metadata",
        "confidence",
        "validation_status",
        "discovery_source",
    }
    updates = {key: value for key, value in updates.items() if key in allowed}
    if "metadata" in updates:
        updates["metadata"] = _safe_json_object(updates["metadata"], "metadata")
    if "confidence" in updates and updates["confidence"] not in Target.Confidence.values:
        raise ValidationError({"confidence": "Invalid confidence."})
    if (
        "validation_status" in updates
        and updates["validation_status"] not in Target.ValidationStatus.values
    ):
        raise ValidationError({"validation_status": "Invalid validation status."})
    if "name" in updates:
        updates["name"] = (updates["name"] or "").strip()[:200]
    if "discovery_source" in updates:
        updates["discovery_source"] = (updates["discovery_source"] or "").strip()[:80]

    tasks = None
    if task_ids is not None:
        tasks = _resolve_tasks(target.engagement, task_ids)

    before = _target_snapshot(target)
    changed_fields = []
    for field, value in updates.items():
        if getattr(target, field) != value:
            setattr(target, field, value)
            changed_fields.append(field)
    tasks_changed = False
    if tasks is not None:
        current = set(target.tasks.values_list("id", flat=True))
        tasks_changed = current != {task.id for task in tasks}
    if not changed_fields and not tasks_changed:
        return target

    correlation_id = str(uuid.uuid4())
    with transaction.atomic():
        target.save()
        if tasks is not None:
            target.tasks.set(tasks)
        after = _target_snapshot(target)
        summary = f"Updated target {target.kind}:{target.identifier}."
        record_audit_event(
            engagement=target.engagement,
            actor=actor,
            action=EngagementAuditEvent.Action.TARGET_UPDATED,
            target_type="target",
            target_id=str(target.id),
            summary=summary,
            details={
                "before": before,
                "after": after,
                "changed_fields": changed_fields
                + (["task_ids"] if tasks_changed else []),
            },
            correlation_id=correlation_id,
        )
        record_event(
            engagement=target.engagement,
            event_type="target.updated",
            actor=actor,
            payload={
                **after,
                "target_id": str(target.id),
                "before": before,
                "after": after,
                "summary": summary,
            },
            correlation_id=correlation_id,
        )
    return target


def _endpoint_snapshot(endpoint: Endpoint) -> dict:
    return {
        "id": str(endpoint.id),
        "target_id": str(endpoint.target_id),
        "method": endpoint.method,
        "scheme": endpoint.scheme,
        "host": endpoint.host,
        "port": endpoint.port,
        "path": endpoint.path,
        "url": endpoint.url,
        "auth_context": endpoint.auth_context,
        "parameters": endpoint.parameters,
        "parameter_shape": endpoint.parameter_shape,
        "behavior": endpoint.behavior,
        "request_ref": endpoint.request_ref,
        "response_ref": endpoint.response_ref,
        "technology_hints": endpoint.technology_hints,
        "confidence": endpoint.confidence,
        "validation_status": endpoint.validation_status,
        "provenance": endpoint.provenance,
        "task_ids": sorted(
            str(task_id) for task_id in endpoint.tasks.values_list("id", flat=True)
        ),
    }


def discover_endpoint(*, engagement, actor, data: dict) -> tuple[Endpoint, bool]:
    target = data.get("target")
    if target is None:
        target_id = data.get("target_id")
        if not target_id:
            raise ValidationError({"target_id": "This field is required."})
        target = Target.objects.filter(id=target_id, engagement=engagement).first()
        if target is None:
            raise ValidationError(
                {"target_id": "Target must belong to this engagement."}
            )
    if target.engagement_id != engagement.id:
        raise ValidationError({"target_id": "Target must belong to this engagement."})
    normalized, normalized_key, _ = normalize_endpoint(
        target=target,
        method=data.get("method") or "GET",
        scheme=data.get("scheme") or "",
        host=data.get("host") or "",
        port=data.get("port"),
        path=data.get("path") or "/",
        auth_context=data.get("auth_context") or "",
        parameters=data.get("parameters") or {},
        behavior=data.get("behavior") or "",
    )
    technology_hints = data.get("technology_hints") or []
    if not isinstance(technology_hints, list) or any(
        not isinstance(item, str) for item in technology_hints
    ):
        raise ValidationError(
            {"technology_hints": "Must be a list of technology strings."}
        )
    metadata = _safe_json_object(data.get("metadata"), "metadata")
    tasks = _resolve_tasks(engagement, data.get("task_ids"))
    confidence = data.get("confidence") or Endpoint.Confidence.MEDIUM
    if confidence not in Endpoint.Confidence.values:
        raise ValidationError({"confidence": "Invalid confidence."})
    validation_status = (
        data.get("validation_status") or Endpoint.ValidationStatus.UNVALIDATED
    )
    if validation_status not in Endpoint.ValidationStatus.values:
        raise ValidationError({"validation_status": "Invalid validation status."})
    source = (data.get("discovery_source") or "").strip()[:80]

    existing = find_endpoint_for_identity(
        engagement=engagement, target=target, normalized=normalized
    )
    classification_hints = list(technology_hints)
    classification_metadata = dict(metadata)
    if existing is not None:
        classification_hints.extend(existing.technology_hints or [])
        if isinstance(existing.metadata, dict):
            classification_metadata = {**existing.metadata, **metadata}
    metadata = {
        **metadata,
        "endpoint_class": classify_endpoint(
            path=normalized["path"],
            host=normalized["host"],
            metadata=classification_metadata,
            technology_hints=classification_hints,
        ),
    }
    now = timezone.now()
    provenance_extra = {"method": normalized["method"], "path": normalized["path"]}
    if isinstance(data.get("observation_provenance"), dict):
        provenance_extra["observation"] = sanitize_data(
            data["observation_provenance"]
        )
    entry = _provenance_entry(
        source=source or "manual",
        actor=actor,
        task_id=data.get("source_task_id"),
        agent_run_id=data.get("source_agent_run_id"),
        extra=provenance_extra,
    )
    if existing is not None:
        provenance = list(existing.provenance or [])
        provenance.append(entry)
        existing.provenance = provenance
        existing.last_seen_at = now
        updated_fields = ["provenance", "last_seen_at", "updated_at"]
        if existing.auth_context != normalized["auth_context"]:
            existing.auth_context = normalized["auth_context"]
            updated_fields.append("auth_context")
        if existing.normalized_key != normalized_key:
            existing.normalized_key = normalized_key
            updated_fields.append("normalized_key")
        for field in ("request_ref", "response_ref"):
            if data.get(field) and not getattr(existing, field):
                setattr(existing, field, str(data[field])[:500])
                updated_fields.append(field)
        if technology_hints and not existing.technology_hints:
            existing.technology_hints = list(dict.fromkeys(technology_hints))
            updated_fields.append("technology_hints")
        if metadata:
            existing.metadata = {**(existing.metadata or {}), **metadata}
            updated_fields.append("metadata")
        existing.save(update_fields=updated_fields)
        if tasks:
            existing.tasks.add(*tasks)
        return existing, False

    correlation_id = str(uuid.uuid4())
    endpoint = Endpoint(
        id=uuid.uuid4(),
        engagement=engagement,
        target=target,
        normalized_key=normalized_key,
        discovery_source=source,
        discovered_by=actor if getattr(actor, "is_authenticated", False) else None,
        confidence=confidence,
        validation_status=validation_status,
        provenance=[entry],
        metadata=metadata,
        technology_hints=list(dict.fromkeys(technology_hints)),
        request_ref=(data.get("request_ref") or "")[:500],
        response_ref=(data.get("response_ref") or "")[:500],
        source_task_id=data.get("source_task_id"),
        source_agent_run_id=data.get("source_agent_run_id"),
        **normalized,
    )
    with transaction.atomic():
        endpoint.save()
        if tasks:
            endpoint.tasks.set(tasks)
        details = _endpoint_snapshot(endpoint)
        summary = f"Discovered endpoint {endpoint.method} {endpoint.url}."
        record_audit_event(
            engagement=engagement,
            actor=actor,
            action=EngagementAuditEvent.Action.ENDPOINT_DISCOVERED,
            target_type="endpoint",
            target_id=str(endpoint.id),
            summary=summary,
            details={"endpoint": details},
            correlation_id=correlation_id,
        )
        record_event(
            engagement=engagement,
            event_type="endpoint.discovered",
            actor=actor,
            payload={
                **details,
                "endpoint_id": str(endpoint.id),
                "target_id": str(target.id),
                "summary": summary,
            },
            correlation_id=correlation_id,
            task_id=endpoint.source_task_id,
            agent_run_id=endpoint.source_agent_run_id,
        )
    return endpoint, True


def update_endpoint(*, endpoint: Endpoint, actor, changes: dict) -> Endpoint:
    updates = dict(changes)
    immutable = {"target", "target_id", "normalized_key", "method", "path", "scheme", "host", "port", "auth_context", "parameter_shape", "behavior"}
    if immutable.intersection(updates):
        raise ValidationError(
            {"detail": "Endpoint identity fields cannot be changed; discover a new endpoint variant instead."}
        )
    task_ids = updates.pop("task_ids", None)
    allowed = {
        "request_ref",
        "response_ref",
        "technology_hints",
        "confidence",
        "validation_status",
        "metadata",
        "discovery_source",
        "parameters",
    }
    updates = {key: value for key, value in updates.items() if key in allowed}
    if "technology_hints" in updates:
        hints = updates["technology_hints"]
        if not isinstance(hints, list) or any(not isinstance(item, str) for item in hints):
            raise ValidationError({"technology_hints": "Must be a list of strings."})
        updates["technology_hints"] = list(dict.fromkeys(hints))
    if "parameters" in updates:
        _safe_json_object(updates["parameters"], "parameters")
    if "metadata" in updates:
        updates["metadata"] = _safe_json_object(updates["metadata"], "metadata")
    if "confidence" in updates and updates["confidence"] not in Endpoint.Confidence.values:
        raise ValidationError({"confidence": "Invalid confidence."})
    if (
        "validation_status" in updates
        and updates["validation_status"] not in Endpoint.ValidationStatus.values
    ):
        raise ValidationError({"validation_status": "Invalid validation status."})
    for field in ("request_ref", "response_ref"):
        if field in updates:
            updates[field] = (updates[field] or "")[:500]
    if "discovery_source" in updates:
        updates["discovery_source"] = (updates["discovery_source"] or "").strip()[:80]
    tasks = None
    if task_ids is not None:
        tasks = _resolve_tasks(endpoint.engagement, task_ids)
    before = _endpoint_snapshot(endpoint)
    changed_fields = []
    for field, value in updates.items():
        if getattr(endpoint, field) != value:
            setattr(endpoint, field, value)
            changed_fields.append(field)
    tasks_changed = False
    if tasks is not None:
        current = set(endpoint.tasks.values_list("id", flat=True))
        tasks_changed = current != {task.id for task in tasks}
    if not changed_fields and not tasks_changed:
        return endpoint
    correlation_id = str(uuid.uuid4())
    with transaction.atomic():
        endpoint.save()
        if tasks is not None:
            endpoint.tasks.set(tasks)
        after = _endpoint_snapshot(endpoint)
        summary = f"Updated endpoint {endpoint.method} {endpoint.url}."
        record_audit_event(
            engagement=endpoint.engagement,
            actor=actor,
            action=EngagementAuditEvent.Action.ENDPOINT_UPDATED,
            target_type="endpoint",
            target_id=str(endpoint.id),
            summary=summary,
            details={
                "before": before,
                "after": after,
                "changed_fields": changed_fields
                + (["task_ids"] if tasks_changed else []),
            },
            correlation_id=correlation_id,
        )
        record_event(
            engagement=endpoint.engagement,
            event_type="endpoint.updated",
            actor=actor,
            payload={
                **after,
                "endpoint_id": str(endpoint.id),
                "target_id": str(endpoint.target_id),
                "before": before,
                "after": after,
                "summary": summary,
            },
            correlation_id=correlation_id,
        )
    return endpoint
