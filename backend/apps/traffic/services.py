"""Sanitized capture, binding, search helpers, and audit for HTTP traffic (#70)."""

from __future__ import annotations

import logging
import re
import uuid
from urllib.parse import urlsplit

from apps.accounts.permissions import can_manage_findings, can_review_findings
from apps.engagements.audit import record_audit_event
from apps.engagements.models import EngagementAuditEvent
from apps.events.services import record_event
from apps.evidence import services as evidence_services
from apps.evidence.models import EvidenceArtifact
from apps.evidence.redaction import scan_and_redact_text
from apps.evidence.storage import LocalEvidenceStorage
from apps.findings.models import Finding
from apps.targets.models import Endpoint, Target
from django.conf import settings
from django.db import transaction
from django.db.models import Q
from django.utils import timezone
from rest_framework.exceptions import PermissionDenied, ValidationError

from .models import TrafficExchange, TrafficFindingBinding

logger = logging.getLogger("metis.traffic")

_METHOD_RE = re.compile(r"^[A-Z!#$%&'*+.^_`|~-]{1,16}$")
_MEDIA_TYPE_RE = re.compile(
    r"^[a-z0-9][a-z0-9!#$&^_.+-]{0,126}/[a-z0-9][a-z0-9!#$&^_.+-]{0,126}"
    r"(\s*;\s*[A-Za-z0-9!#$&^_.+-]+=[^;\s]+)*$"
)
_SENSITIVE_HEADER_NAMES = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "api-key",
        "apikey",
        "x-auth-token",
        "x-access-token",
        "x-session-token",
        "x-csrf-token",
        "x-xsrf-token",
        "authentication",
    }
)
_MAX_HEADER_COUNT = 100
_MAX_HEADER_NAME = 128
_MAX_HEADER_VALUE = 4096


def max_body_bytes() -> int:
    try:
        value = int(getattr(settings, "METIS_TRAFFIC_MAX_BODY_BYTES", 1_048_576))
    except (TypeError, ValueError):
        value = 1_048_576
    return max(1024, min(value, 20 * 1024 * 1024))


def max_header_bytes() -> int:
    try:
        value = int(getattr(settings, "METIS_TRAFFIC_MAX_HEADER_BYTES", 65_536))
    except (TypeError, ValueError):
        value = 65_536
    return max(4096, min(value, 1_048_576))


def _to_bytes(value, *, field: str) -> bytes:
    if value is None:
        return b""
    if isinstance(value, bytes):
        return value
    if isinstance(value, bytearray):
        return bytes(value)
    if isinstance(value, str):
        return value.encode("utf-8", errors="replace")
    raise ValidationError({field: "Body must be bytes or text."})


def _bounded_body(data: bytes) -> tuple[bytes, bool]:
    limit = max_body_bytes()
    if len(data) <= limit:
        return data, False
    return data[:limit], True


def _normalize_media_type(value: str, *, binary: bool) -> str:
    candidate = (value or "").strip()
    if not candidate:
        return (
            "application/octet-stream"
            if binary
            else "text/plain; charset=utf-8"
        )
    if len(candidate) > 128 or not _MEDIA_TYPE_RE.fullmatch(candidate.lower()):
        return (
            "application/octet-stream"
            if binary
            else "text/plain; charset=utf-8"
        )
    return candidate.lower()


def _header_value(headers: dict, name: str) -> str:
    target = name.lower()
    for key, value in (headers or {}).items():
        if str(key).lower() == target:
            return str(value)
    return ""


def sanitize_headers(headers, *, policy: dict | None = None) -> dict:
    """Return a bounded header map with secret values redacted.

    Never stores raw Authorization/Cookie/API-key values. Other values are
    passed through the same deterministic redaction detectors as evidence so
    tokens embedded in redirects or custom headers do not leak into traffic
    metadata.
    """
    if headers is None:
        return {}
    if hasattr(headers, "items"):
        items = list(headers.items())
    elif isinstance(headers, (list, tuple)):
        items = list(headers)
    else:
        raise ValidationError({"headers": "Headers must be a mapping or list of pairs."})
    if len(items) > _MAX_HEADER_COUNT:
        raise ValidationError(
            {"headers": f"Too many headers ({len(items)} > {_MAX_HEADER_COUNT})."}
        )
    policy = policy or {}
    sanitized: dict[str, str] = {}
    total_bytes = 0
    for raw_name, raw_value in items:
        name = str(raw_name or "").strip()
        if not name or len(name) > _MAX_HEADER_NAME:
            continue
        if "\r" in name or "\n" in name:
            raise ValidationError({"headers": "Header names may not contain newlines."})
        value = str(raw_value if raw_value is not None else "")
        if "\r" in value or "\n" in value:
            value = value.replace("\r", " ").replace("\n", " ")
        if name.lower() in _SENSITIVE_HEADER_NAMES:
            value = "[REDACTED]"
        else:
            value = scan_and_redact_text(value, policy)["redacted_text"]
        value = value[:_MAX_HEADER_VALUE]
        total_bytes += len(name) + len(value)
        if total_bytes > max_header_bytes():
            break
        key = name
        if key in sanitized:
            sanitized[key] = f"{sanitized[key]}, {value}"[:_MAX_HEADER_VALUE]
        else:
            sanitized[key] = value
    return sanitized


def parse_http_url(url: str, *, policy: dict | None = None) -> dict:
    raw = str(url or "").strip()
    if not raw:
        raise ValidationError({"url": "URL is required."})
    if len(raw) > 4096:
        raise ValidationError({"url": "URL is too long."})
    try:
        parsed = urlsplit(raw)
    except ValueError as exc:
        raise ValidationError({"url": "URL is invalid."}) from exc
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise ValidationError({"url": "Only http and https URLs are supported."})
    host = (parsed.hostname or "").strip().rstrip(".").lower()
    if not host:
        raise ValidationError({"url": "URL must include a host."})
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValidationError({"url": "URL port is invalid."}) from exc
    if port is None:
        port = 443 if scheme == "https" else 80
    path = parsed.path or "/"
    policy = policy or {}
    safe_path = scan_and_redact_text(path, policy)["redacted_text"]
    safe_query = scan_and_redact_text(parsed.query, policy)["redacted_text"]
    # Never retain userinfo credentials; rebuild without them.
    host_display = f"[{host}]" if ":" in host else host
    default_port = 443 if scheme == "https" else 80
    netloc = host_display if port == default_port else f"{host_display}:{port}"
    clean_url = f"{scheme}://{netloc}{safe_path}"
    if safe_query:
        clean_url += f"?{safe_query}"
    return {
        "url": clean_url,
        "scheme": scheme,
        "host": host,
        "port": port,
        "path": safe_path,
        "query": safe_query,
    }


def _uuid_or_none(value):
    if value in (None, ""):
        return None
    try:
        return value if isinstance(value, uuid.UUID) else uuid.UUID(str(value))
    except (TypeError, ValueError, AttributeError) as exc:
        raise ValidationError({"detail": "Invalid UUID reference."}) from exc


def _validate_references(
    *,
    engagement,
    target: Target | None,
    endpoint: Endpoint | None,
    finding: Finding | None = None,
) -> tuple[Target | None, Endpoint | None]:
    if target is not None and target.engagement_id != engagement.id:
        raise ValidationError({"target_id": "Target must belong to this engagement."})
    if endpoint is not None and endpoint.engagement_id != engagement.id:
        raise ValidationError({"endpoint_id": "Endpoint must belong to this engagement."})
    if endpoint is not None:
        if target is not None and endpoint.target_id != target.id:
            raise ValidationError(
                {"endpoint_id": "Endpoint must belong to the selected target."}
            )
        if target is None:
            target = endpoint.target
    if finding is not None and finding.engagement_id != engagement.id:
        raise ValidationError({"finding_id": "Finding must belong to this engagement."})
    return target, endpoint


def _actor_name(actor) -> str:
    if actor is not None and getattr(actor, "is_authenticated", False):
        return actor.get_username()[:160]
    return ""


def _capture_body(
    *,
    exchange: TrafficExchange,
    engagement,
    direction: str,
    data: bytes,
    media_type: str,
    truncated: bool,
    incomplete: bool,
    incomplete_reason: str,
    bytes_received: int,
    expected_length: int | None,
    read_error: str,
    headers: dict,
    source: str,
    tool_invocation=None,
    tool_id: str,
    tool_version: str,
    agent_run_id,
    task_id,
    target,
    endpoint,
    captured_by,
    storage: LocalEvidenceStorage | None,
) -> EvidenceArtifact:
    artifact_type = (
        EvidenceArtifact.ArtifactType.HTTP_REQUEST
        if direction == "request"
        else EvidenceArtifact.ArtifactType.HTTP_RESPONSE
    )
    provenance = {
        "capture": "http_traffic",
        "traffic_exchange_id": str(exchange.id),
        "direction": direction,
        "method": exchange.method,
        "url": exchange.url,
        "host": exchange.host,
        "status_code": exchange.status_code,
        "source": source,
        "body_truncated": truncated,
        "original_size_bytes": exchange.request_size
        if direction == "request"
        else exchange.response_size,
        "body_incomplete": bool(incomplete),
        "incomplete_reason": incomplete_reason or ("size_limit" if truncated else ""),
        "bytes_received": int(bytes_received),
        "expected_length": expected_length,
        "read_error": read_error or "",
    }
    return evidence_services.create_evidence_artifact(
        engagement=engagement,
        data=data,
        media_type=media_type,
        artifact_type=artifact_type,
        classification=EvidenceArtifact.Classification.INTERNAL,
        redaction_status=EvidenceArtifact.RedactionStatus.ORIGINAL,
        provenance=provenance,
        captured_by=captured_by,
        capture_source=EvidenceArtifact.CaptureSource.TOOL,
        tool_invocation=tool_invocation,
        tool_id=tool_id,
        tool_version=tool_version,
        agent_run_id=agent_run_id,
        task_id=task_id,
        endpoint_id=endpoint.id if endpoint else None,
        target_id=target.id if target else None,
        storage=storage,
    )


def capture_exchange(
    *,
    engagement,
    method: str,
    url: str,
    request_headers=None,
    request_body=None,
    status_code: int | None = None,
    reason_phrase: str = "",
    response_headers=None,
    response_body=None,
    duration_ms: int | None = None,
    source: str = TrafficExchange.Source.TOOL,
    tool_invocation=None,
    tool_id: str = "",
    tool_version: str = "",
    agent_run_id=None,
    task_id=None,
    target: Target | None = None,
    endpoint: Endpoint | None = None,
    captured_by=None,
    correlation_id=None,
    metadata: dict | None = None,
    capture_error: str = "",
    response_incomplete_reason: str = "",
    response_expected_length: int | None = None,
    response_bytes_received: int | None = None,
    response_read_error: str = "",
    storage: LocalEvidenceStorage | None = None,
) -> TrafficExchange:
    """Persist one sanitized HTTP exchange and capture bodies as evidence."""
    policy = evidence_services.evidence_policy_for(engagement)
    clean_method = str(method or "").strip().upper()
    if not _METHOD_RE.fullmatch(clean_method):
        raise ValidationError({"method": "Invalid HTTP method."})
    if source not in TrafficExchange.Source.values:
        raise ValidationError({"source": "Invalid traffic source."})
    if status_code is not None:
        try:
            status_code = int(status_code)
        except (TypeError, ValueError) as exc:
            raise ValidationError({"status_code": "Status code must be an integer."}) from exc
        if not 100 <= status_code <= 599:
            raise ValidationError({"status_code": "Status code must be between 100 and 599."})
    if duration_ms is not None:
        try:
            duration_ms = max(0, int(duration_ms))
        except (TypeError, ValueError) as exc:
            raise ValidationError({"duration_ms": "Duration must be an integer."}) from exc
        duration_ms = min(duration_ms, 86_400_000)
    target, endpoint = _validate_references(
        engagement=engagement, target=target, endpoint=endpoint
    )
    if tool_invocation is not None and tool_invocation.engagement_id != engagement.id:
        raise ValidationError(
            {"tool_invocation": "Tool invocation must belong to this engagement."}
        )
    if not isinstance(metadata, dict):
        raise ValidationError({"metadata": "Metadata must be a JSON object."})

    parsed = parse_http_url(url, policy=policy)
    req_headers = sanitize_headers(request_headers, policy=policy)
    resp_headers = sanitize_headers(response_headers, policy=policy)
    req_raw = _to_bytes(request_body, field="request_body")
    resp_raw = _to_bytes(response_body, field="response_body")
    req_capture, req_truncated = _bounded_body(req_raw)
    resp_capture, resp_truncated = _bounded_body(resp_raw)
    req_media = _normalize_media_type(
        _header_value(req_headers, "content-type"), binary=bool(req_raw)
    )
    resp_media = _normalize_media_type(
        _header_value(resp_headers, "content-type"), binary=bool(resp_raw)
    )
    clean_metadata = dict(metadata)

    def _bounded_int(value, *, field: str, minimum: int = 0) -> int | None:
        if value is None or value == "":
            return None
        if isinstance(value, bool):
            raise ValidationError({field: "Must be an integer."})
        try:
            parsed_value = int(value)
        except (TypeError, ValueError) as exc:
            raise ValidationError({field: "Must be an integer."}) from exc
        if parsed_value < minimum:
            raise ValidationError({field: f"Must be >= {minimum}."})
        return parsed_value

    # Explicit incomplete-capture diagnostics (#84). Callers may supply them
    # as arguments or pre-populate the metadata mapping; both are normalized
    # onto the persisted exchange and evidence provenance.
    raw_incomplete = bool(
        clean_metadata.get("response_incomplete")
        or clean_metadata.get("response_body_incomplete")
    )
    reason_text = str(
        response_incomplete_reason
        or clean_metadata.get("response_incomplete_reason")
        or ""
    ).strip()[:120]
    read_error_text = str(
        response_read_error
        or clean_metadata.get("response_read_error")
        or ""
    ).strip()[:1000]
    expected_value = _bounded_int(
        response_expected_length
        if response_expected_length is not None
        else clean_metadata.get("response_expected_length"),
        field="response_expected_length",
    )
    provided_bytes_received = _bounded_int(
        response_bytes_received
        if response_bytes_received is not None
        else clean_metadata.get("response_bytes_received"),
        field="response_bytes_received",
    )
    resp_incomplete = bool(
        raw_incomplete or reason_text or read_error_text or resp_truncated
    )
    if resp_incomplete and not reason_text:
        reason_text = "size_limit" if resp_truncated else "incomplete_read"
    resp_bytes_received = max(
        provided_bytes_received
        if provided_bytes_received is not None
        else len(resp_raw),
        len(resp_capture),
    )
    if req_truncated:
        clean_metadata["request_body_truncated"] = True
    if resp_truncated:
        clean_metadata["response_body_truncated"] = True
    if resp_incomplete:
        clean_metadata["response_incomplete"] = True
        clean_metadata["response_incomplete_reason"] = reason_text[:120]
        clean_metadata["response_bytes_received"] = resp_bytes_received
        clean_metadata["response_expected_length"] = expected_value
        clean_metadata["response_read_error"] = read_error_text

    exchange_id = uuid.uuid4()
    exchange = TrafficExchange.objects.create(
        id=exchange_id,
        engagement=engagement,
        source=source,
        method=clean_method,
        url=parsed["url"],
        scheme=parsed["scheme"],
        host=parsed["host"],
        port=parsed["port"],
        path=parsed["path"],
        query=parsed["query"],
        status_code=status_code,
        reason_phrase=str(reason_phrase or "")[:255],
        request_headers=req_headers,
        response_headers=resp_headers,
        request_media_type=req_media,
        response_media_type=resp_media,
        request_size=len(req_raw),
        response_size=len(resp_raw),
        duration_ms=duration_ms,
        tool_invocation=tool_invocation,
        tool_id=(tool_id or getattr(tool_invocation, "tool_id", "") or "")[:64],
        tool_version=(
            tool_version or getattr(tool_invocation, "tool_version", "") or ""
        )[:32],
        agent_run_id=_uuid_or_none(agent_run_id),
        task_id=_uuid_or_none(task_id),
        target=target,
        endpoint=endpoint,
        correlation_id=_uuid_or_none(correlation_id) or uuid.uuid4(),
        metadata=clean_metadata,
        capture_error=str(capture_error or "")[:4000],
    )

    errors: list[str] = []
    req_art = None
    resp_art = None
    if req_capture:
        try:
            req_art = _capture_body(
                exchange=exchange,
                engagement=engagement,
                direction="request",
                data=req_capture,
                media_type=req_media,
                truncated=req_truncated,
                incomplete=req_truncated,
                incomplete_reason="size_limit" if req_truncated else "",
                bytes_received=len(req_raw),
                expected_length=None,
                read_error="",
                headers=req_headers,
                source=source,
                tool_invocation=tool_invocation,
                tool_id=exchange.tool_id,
                tool_version=exchange.tool_version,
                agent_run_id=exchange.agent_run_id,
                task_id=exchange.task_id,
                target=target,
                endpoint=endpoint,
                captured_by=captured_by,
                storage=storage,
            )
        except Exception as exc:
            logger.exception("Failed to capture HTTP request body evidence.")
            errors.append(f"request_evidence: {type(exc).__name__}: {exc}")
    if resp_capture:
        try:
            resp_art = _capture_body(
                exchange=exchange,
                engagement=engagement,
                direction="response",
                data=resp_capture,
                media_type=resp_media,
                truncated=resp_truncated,
                incomplete=resp_incomplete,
                incomplete_reason=reason_text,
                bytes_received=resp_bytes_received,
                expected_length=expected_value,
                read_error=read_error_text,
                headers=resp_headers,
                source=source,
                tool_invocation=tool_invocation,
                tool_id=exchange.tool_id,
                tool_version=exchange.tool_version,
                agent_run_id=exchange.agent_run_id,
                task_id=exchange.task_id,
                target=target,
                endpoint=endpoint,
                captured_by=captured_by,
                storage=storage,
            )
        except Exception as exc:
            logger.exception("Failed to capture HTTP response body evidence.")
            errors.append(f"response_evidence: {type(exc).__name__}: {exc}")

    if req_art is not None or resp_art is not None or errors:
        exchange.request_evidence = req_art
        exchange.response_evidence = resp_art
        if errors:
            exchange.capture_error = "; ".join(errors)[:4000]
        exchange.save(
            update_fields=["request_evidence", "response_evidence", "capture_error"]
        )

    summary = (
        f"Captured {exchange.method} {exchange.host}{exchange.path} "
        f"({status_code if status_code is not None else 'no response'})."
    )
    details = {
        "exchange_id": str(exchange.id),
        "method": exchange.method,
        "host": exchange.host,
        "path": exchange.path,
        "status_code": exchange.status_code,
        "source": exchange.source,
        "request_size": exchange.request_size,
        "response_size": exchange.response_size,
        "request_evidence_id": str(req_art.id) if req_art else None,
        "response_evidence_id": str(resp_art.id) if resp_art else None,
        "response_incomplete": resp_incomplete,
        "response_incomplete_reason": reason_text if resp_incomplete else "",
    }
    with transaction.atomic():
        record_audit_event(
            engagement=engagement,
            actor=captured_by,
            action=EngagementAuditEvent.Action.TRAFFIC_CAPTURED,
            target_type="traffic_exchange",
            target_id=str(exchange.id),
            summary=summary,
            details=details,
            correlation_id=str(exchange.correlation_id),
        )
        record_event(
            engagement=engagement,
            event_type="traffic.captured",
            actor=captured_by,
            payload={**details, "summary": summary},
            correlation_id=str(exchange.correlation_id),
            task_id=exchange.task_id,
            finding_id=None,
            agent_run_id=exchange.agent_run_id,
        )
    return exchange


def bind_finding(
    *,
    exchange: TrafficExchange,
    finding: Finding,
    actor,
    role: str = TrafficFindingBinding.Role.SUPPORTING,
    note: str = "",
    system_actor_name: str = "",
) -> TrafficFindingBinding:
    """Bind an exchange to a finding within the same engagement."""
    engagement = exchange.engagement
    if finding.engagement_id != engagement.id:
        raise ValidationError(
            {"finding_id": "Finding must belong to the same engagement as the traffic."}
        )
    system_name = (system_actor_name or "").strip()[:160]
    if not system_name and not (
        can_manage_findings(actor, engagement)
        or can_review_findings(actor, engagement)
    ):
        raise PermissionDenied(
            "Only engagement leads, operators, and reviewers may bind traffic evidence."
        )
    if role not in TrafficFindingBinding.Role.values:
        raise ValidationError({"role": "Invalid binding role."})
    if len(note or "") > 4000:
        raise ValidationError({"note": "Binding note is too long."})
    clean_note = (note or "").strip()
    correlation_id = str(uuid.uuid4())
    with transaction.atomic():
        binding, created = TrafficFindingBinding.objects.get_or_create(
            exchange=exchange,
            finding=finding,
            defaults={
                "engagement": engagement,
                "role": role,
                "note": clean_note,
                "bound_by": actor if getattr(actor, "is_authenticated", False) else None,
                "bound_by_name": system_name or _actor_name(actor) or "system",
            },
        )
        changed = created
        if not created:
            update_fields = []
            if binding.role != role:
                binding.role = role
                update_fields.append("role")
            if binding.note != clean_note:
                binding.note = clean_note
                update_fields.append("note")
            if update_fields:
                binding.updated_at = timezone.now()
                binding.save(update_fields=[*update_fields, "updated_at"])
                changed = True
        if changed:
            summary = f"Bound traffic exchange {exchange.id} to finding '{finding.title}'."
            details = {
                "binding_id": str(binding.id),
                "exchange_id": str(exchange.id),
                "finding_id": str(finding.id),
                "role": binding.role,
            }
            record_audit_event(
                engagement=engagement,
                actor=actor,
                action=EngagementAuditEvent.Action.TRAFFIC_BOUND,
                target_type="traffic_binding",
                target_id=str(binding.id),
                summary=summary,
                details=details,
                rationale=clean_note,
                correlation_id=correlation_id,
            )
            record_event(
                engagement=engagement,
                event_type="traffic.bound",
                actor=actor,
                payload={**details, "summary": summary},
                correlation_id=correlation_id,
                finding_id=finding.id,
                task_id=exchange.task_id,
                agent_run_id=exchange.agent_run_id,
            )
    return binding


def _traffic_binding_role(
    *, exchange: TrafficExchange, finding: Finding, proposal_url: str
) -> str:
    """Prefer PRIMARY for the exchange matching the finding endpoint/proposal URL."""
    candidate_urls = []
    if proposal_url:
        candidate_urls.append(str(proposal_url))
    if finding.endpoint_id:
        endpoint = getattr(finding, "endpoint", None)
        if endpoint is not None:
            candidate_urls.append(endpoint.url)
    exchange_host = (exchange.host or "").rstrip(".").lower()
    exchange_path = exchange.path or "/"
    for candidate_url in candidate_urls:
        try:
            parsed = urlsplit(candidate_url)
            parsed_host = (parsed.hostname or "").rstrip(".").lower()
            default_port = 443 if (parsed.scheme or "").lower() == "https" else 80
            parsed_port = parsed.port or default_port
            parsed_path = parsed.path or "/"
        except ValueError:
            continue
        if (
            parsed_host
            and parsed_host == exchange_host
            and parsed_port == exchange.port
            and parsed_path == exchange_path
        ):
            return TrafficFindingBinding.Role.PRIMARY
    if (
        exchange.endpoint_id
        and finding.endpoint_id
        and exchange.endpoint_id == finding.endpoint_id
    ):
        return TrafficFindingBinding.Role.PRIMARY
    return TrafficFindingBinding.Role.SUPPORTING


def bind_referenced_exchanges(
    *,
    finding: Finding,
    evidence_refs,
    actor=None,
    system_actor_name: str = "",
    note: str = "",
    proposal_url: str = "",
) -> list[TrafficFindingBinding]:
    """Auto-bind in-engagement exchanges whose evidence is referenced (#88)."""
    engagement = finding.engagement
    refs = sorted(
        {
            str(ref).strip()[:500]
            for ref in (evidence_refs or [])
            if isinstance(ref, str) and str(ref).strip()
        }
    )
    if not refs:
        return []
    artifact_query = Q(storage_ref__in=refs)
    artifact_ids_from_refs = []
    for ref in refs:
        try:
            artifact_ids_from_refs.append(uuid.UUID(ref))
        except (TypeError, ValueError, AttributeError):
            continue
    if artifact_ids_from_refs:
        artifact_query |= Q(id__in=artifact_ids_from_refs)
    artifact_ids = list(
        EvidenceArtifact.objects.filter(
            engagement=engagement, purged_at__isnull=True
        )
        .filter(artifact_query)
        .values_list("id", flat=True)
    )
    if not artifact_ids:
        return []
    exchanges = list(
        TrafficExchange.objects.filter(engagement=engagement)
        .filter(
            Q(request_evidence_id__in=artifact_ids)
            | Q(response_evidence_id__in=artifact_ids)
        )
        .select_related("endpoint")
        .order_by("captured_at", "id")
    )
    bindings: list[TrafficFindingBinding] = []
    clean_note = (note or "Auto-bound referenced discovery traffic evidence.")[:4000]
    for exchange in exchanges:
        role = _traffic_binding_role(
            exchange=exchange, finding=finding, proposal_url=proposal_url
        )
        bindings.append(
            bind_finding(
                exchange=exchange,
                finding=finding,
                actor=actor,
                role=role,
                note=clean_note,
                system_actor_name=system_actor_name,
            )
        )
    return bindings


def unbind_finding(
    *,
    exchange: TrafficExchange,
    finding: Finding,
    actor,
) -> bool:
    engagement = exchange.engagement
    if finding.engagement_id != engagement.id:
        raise ValidationError(
            {"finding_id": "Finding must belong to the same engagement as the traffic."}
        )
    if not (
        can_manage_findings(actor, engagement)
        or can_review_findings(actor, engagement)
    ):
        raise PermissionDenied(
            "Only engagement leads, operators, and reviewers may unbind traffic evidence."
        )
    correlation_id = str(uuid.uuid4())
    with transaction.atomic():
        binding = TrafficFindingBinding.objects.filter(
            exchange=exchange, finding=finding
        ).first()
        if binding is None:
            return False
        binding_id = binding.id
        binding.delete()
        details = {
            "binding_id": str(binding_id),
            "exchange_id": str(exchange.id),
            "finding_id": str(finding.id),
        }
        summary = f"Unbound traffic exchange {exchange.id} from finding '{finding.title}'."
        record_audit_event(
            engagement=engagement,
            actor=actor,
            action=EngagementAuditEvent.Action.TRAFFIC_UNBOUND,
            target_type="traffic_binding",
            target_id=str(binding_id),
            summary=summary,
            details=details,
            correlation_id=correlation_id,
        )
        record_event(
            engagement=engagement,
            event_type="traffic.unbound",
            actor=actor,
            payload={**details, "summary": summary},
            correlation_id=correlation_id,
            finding_id=finding.id,
            task_id=exchange.task_id,
            agent_run_id=exchange.agent_run_id,
        )
    return True


def exchange_capture_incomplete(exchange: TrafficExchange) -> bool:
    """Whether the exchange response was captured incompletely/truncated (#84)."""
    metadata = exchange.metadata if isinstance(exchange.metadata, dict) else {}
    if (
        metadata.get("response_incomplete")
        or metadata.get("response_body_incomplete")
        or metadata.get("response_body_truncated")
    ):
        return True
    artifact = (
        exchange.response_evidence
        if getattr(exchange, "response_evidence_id", None)
        else None
    )
    return bool(
        artifact is not None
        and isinstance(artifact.provenance, dict)
        and (
            artifact.provenance.get("body_incomplete")
            or artifact.provenance.get("body_truncated")
        )
    )


def finding_has_bound_traffic_evidence(finding: Finding) -> bool:
    """Whether a finding has an integrity-verified, non-purged traffic proof.

    Confirmation must not rely on a purged, missing, tampered, or incompletely
    captured body artifact; at least one complete request/response artifact
    bound to the finding must still verify against its stored SHA-256 and size.
    """
    bindings = TrafficFindingBinding.objects.filter(
        finding=finding, engagement_id=finding.engagement_id
    ).select_related("exchange", "exchange__response_evidence")
    for binding in bindings:
        exchange = binding.exchange
        metadata = exchange.metadata if isinstance(exchange.metadata, dict) else {}
        if metadata.get("request_body_truncated") or exchange_capture_incomplete(
            exchange
        ):
            continue
        evidence_ids = [
            evidence_id
            for evidence_id in (exchange.request_evidence_id, exchange.response_evidence_id)
            if evidence_id
        ]
        if not evidence_ids:
            continue
        artifacts = EvidenceArtifact.objects.filter(
            id__in=evidence_ids,
            engagement_id=finding.engagement_id,
            purged_at__isnull=True,
        )
        for artifact in artifacts:
            verification = evidence_services.verify_artifact_integrity(artifact)
            if verification.get("valid"):
                return True
    return False
