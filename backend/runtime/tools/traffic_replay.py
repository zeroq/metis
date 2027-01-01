"""Explicit scoped replay of a captured HTTP exchange (#70).

Replay is intentionally runtime-only: scope/DNS/redirect validation, per-target
throttling/concurrency admission, approval policy, and durable audit all run
before any socket is opened. Redirects are followed explicitly and every hop
is revalidated; connections pin to the validated IP to prevent DNS rebinding.
Sensitive stored header values were redacted at capture time and are omitted
from replay unless explicitly supplied as per-call overrides.
"""

from __future__ import annotations

import logging
import re
import time
from dataclasses import dataclass
from typing import Any
from urllib.parse import urljoin, urlsplit

from apps.approvals import services as approval_services
from apps.approvals.services import ApprovalError
from apps.engagements.audit import record_audit_event
from apps.engagements.autonomy import autonomy_policy
from apps.engagements.models import Engagement, EngagementAuditEvent
from apps.events.services import record_event
from apps.evidence import services as evidence_services
from apps.evidence.models import EvidenceArtifact
from apps.evidence.storage import LocalEvidenceStorage
from apps.executions.models import ToolInvocation
from django.db import transaction
from django.utils import timezone

from .exceptions import ToolExecutionError, ToolPolicyViolation, ToolTimeoutError
from .http_pinned import pinned_connection, read_response_bounded
from .network_policy import (
    EgressAudit,
    EgressBlocked,
    EgressPolicy,
    max_redirect_hops,
)
from .policy import enforce_blackout, resolve_replay_limits
from .rate_limit import admit_target_concurrency, enforce_target_throttle

logger = logging.getLogger("metis.runtime.tools.traffic_replay")

_HEADER_NAME_RE = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,128}$")
_HOP_BY_HOP_HEADERS = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "proxy-connection",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
        "content-length",
        "host",
    }
)
_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
_SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


@dataclass(frozen=True)
class ReplayResult:
    exchange: Any
    invocation: ToolInvocation
    status_code: int
    reason_phrase: str
    response_headers: dict[str, str]
    response_body: bytes
    truncated: bool
    redirect_chain: tuple[dict, ...]


def replay_requires_approval(engagement, method: str) -> bool:
    """Deterministic replay approval policy.

    Supervised mode or listing ``traffic.replay`` in
    ``approval_required_tools`` gates every replay. State-changing methods are
    also gated while ``require_intrusive_action_approval`` is enabled.
    """
    policy = autonomy_policy(engagement)
    if policy.get("mode") == "SUPERVISED":
        return True
    configured = policy.get("approval_required_tools") or []
    if isinstance(configured, list) and "traffic.replay" in configured:
        return True
    if method.upper() in _SAFE_METHODS:
        return False
    return bool(policy.get("require_intrusive_action_approval", True))


def _validate_header_override(name: str, value: str) -> tuple[str, str]:
    if not isinstance(name, str) or not _HEADER_NAME_RE.fullmatch(name):
        raise ToolPolicyViolation("Replay header name is invalid.")
    if name.lower() in _HOP_BY_HOP_HEADERS:
        raise ToolPolicyViolation(f"Replay may not override hop-by-hop header '{name}'.")
    if not isinstance(value, str):
        raise ToolPolicyViolation(f"Replay header '{name}' must be a string.")
    if "\r" in value or "\n" in value or "\x00" in value:
        raise ToolPolicyViolation(f"Replay header '{name}' contains invalid characters.")
    if len(value) > 4096:
        raise ToolPolicyViolation(f"Replay header '{name}' exceeds 4096 characters.")
    return name, value


def _prepare_headers(stored: dict, overrides: dict | None) -> dict[str, str]:
    headers: dict[str, str] = {}
    for raw_name, raw_value in (stored or {}).items():
        name = str(raw_name or "").strip()
        value = str(raw_value if raw_value is not None else "")
        if not name or not _HEADER_NAME_RE.fullmatch(name):
            continue
        if name.lower() in _HOP_BY_HOP_HEADERS:
            continue
        if "[REDACTED" in value or value == "[REDACTED]":
            continue
        headers[name] = value
    for raw_name, raw_value in (overrides or {}).items():
        name, value = _validate_header_override(str(raw_name), raw_value)
        for existing in [key for key in headers if key.lower() == name.lower()]:
            del headers[existing]
        headers[name] = value
    if len(headers) > 100:
        raise ToolPolicyViolation("Too many replay headers (max 100).")
    return headers


def _load_request_body(exchange, storage: LocalEvidenceStorage | None) -> bytes:
    metadata = exchange.metadata if isinstance(exchange.metadata, dict) else {}
    if metadata.get("request_body_truncated"):
        raise ToolExecutionError(
            "Captured request body was truncated at capture time; replay refused "
            "to avoid sending an incomplete request."
        )
    artifact = None
    if exchange.request_evidence_id:
        artifact = EvidenceArtifact.objects.filter(
            pk=exchange.request_evidence_id,
            engagement_id=exchange.engagement_id,
        ).first()
    if artifact is None:
        if exchange.request_size:
            raise ToolExecutionError(
                "Captured request body evidence is unavailable; replay refused."
            )
        return b""
    if artifact.purged_at is not None:
        raise ToolExecutionError(
            "Captured request body evidence has been purged; replay refused."
        )
    content, verification = evidence_services.load_verified_content(
        artifact, storage=storage or LocalEvidenceStorage()
    )
    if content is None:
        reason = verification.get("reason") or "integrity verification failed"
        raise ToolExecutionError(f"Captured request body cannot be replayed: {reason}")
    return content


def _record_replay_blocked(
    *,
    engagement,
    actor,
    invocation: ToolInvocation,
    exchange,
    reason: str,
    egress_audit: dict | None,
) -> None:
    try:
        correlation_id = str(invocation.correlation_id)
        summary = f"Blocked replay of traffic exchange {exchange.id}: {reason}"
        details = {
            "invocation_id": str(invocation.id),
            "source_exchange_id": str(exchange.id),
            "reason": reason[:1000],
            "egress_audit": egress_audit or {},
        }
        record_audit_event(
            engagement=engagement,
            actor=actor,
            action=EngagementAuditEvent.Action.TRAFFIC_REPLAY_BLOCKED,
            target_type="traffic_exchange",
            target_id=str(exchange.id),
            summary=summary,
            details=details,
            correlation_id=correlation_id,
        )
        record_event(
            engagement=engagement,
            event_type="traffic.replay.blocked",
            actor=actor,
            payload={**details, "summary": summary},
            correlation_id=correlation_id,
            task_id=invocation.task_id,
            finding_id=invocation.finding_id,
            agent_run_id=invocation.agent_run_id,
        )
    except Exception:
        logger.exception("Failed to record blocked traffic replay audit.")


def _finish_invocation(
    invocation: ToolInvocation,
    *,
    status: str,
    error_message: str = "",
    egress_audit: dict | None = None,
    arguments: dict | None = None,
) -> None:
    invocation.status = status
    invocation.error_message = error_message[:4000]
    invocation.finished_at = timezone.now()
    if egress_audit is not None:
        invocation.egress_audit = egress_audit
    if arguments is not None:
        invocation.arguments = arguments
    invocation.save(
        update_fields=[
            "status",
            "error_message",
            "finished_at",
            "egress_audit",
            "arguments",
        ]
    )


def replay_exchange(
    *,
    exchange,
    actor=None,
    approval_request_id: str | None = None,
    header_overrides: dict | None = None,
    storage: LocalEvidenceStorage | None = None,
) -> ReplayResult:
    """Replay a captured exchange with scope, policy, throttling, and audit."""
    engagement = exchange.engagement
    method = exchange.method.upper()
    source_url = exchange.url
    invocation = ToolInvocation.objects.create(
        engagement=engagement,
        tool_id="traffic.replay",
        tool_version="1",
        targets=[source_url],
        arguments={"exchange_id": str(exchange.id), "method": method, "url": source_url},
        task_id=exchange.task_id,
        finding_id=None,
        endpoint_id=exchange.endpoint_id,
        target_id=exchange.target_id,
        agent_run_id=exchange.agent_run_id,
    )
    egress = EgressAudit()
    approval_request = None

    try:
        policy = EgressPolicy(engagement, audit=egress)
        limits = resolve_replay_limits(engagement)
        stop = (
            Engagement.objects.filter(pk=engagement.pk)
            .values("execution_stopped_at", "execution_stop_reason")
            .first()
        )
        if stop is not None and stop["execution_stopped_at"] is not None:
            reason = (stop.get("execution_stop_reason") or "").strip()
            detail = f" ({reason})" if reason else ""
            raise ToolPolicyViolation(
                f"Engagement '{engagement.slug}' execution is stopped{detail}."
            )

        enforce_blackout(limits)
        initial_decision = policy.validate_or_raise(source_url, stage="preflight")

        if replay_requires_approval(engagement, method):
            action = approval_services.canonical_tool_action(
                tool_id="traffic.replay",
                targets=[source_url],
                args=[str(exchange.id)],
            )
            if approval_request_id:
                try:
                    approval_request = approval_services.resolve_approval_for_action(
                        engagement=engagement,
                        approval_request_id=approval_request_id,
                        action=action,
                    )
                except ApprovalError as exc:
                    raise ToolPolicyViolation(str(exc)) from exc
            else:
                raise ToolPolicyViolation(
                    "Traffic replay requires explicit human approval before execution."
                )
            invocation.approval_request = approval_request
            invocation.approved = True
            invocation.save(update_fields=["approval_request", "approved"])

        with transaction.atomic():
            enforce_target_throttle(engagement, [source_url], limits, invocation)
            admit_target_concurrency(engagement, [source_url], limits, invocation)

        body = _load_request_body(exchange, storage)
        headers = _prepare_headers(exchange.request_headers, header_overrides)
        from apps.traffic.services import max_body_bytes

        capture_limit = max_body_bytes()
        max_redirects = max_redirect_hops()
        redirect_chain: list[dict] = []
        current_url = source_url
        current_method = method
        current_body = body
        current_headers = headers
        hop = 0
        started = time.monotonic()
        response_status: int | None = None
        response_reason = ""
        response_headers: list[tuple[str, str]] = []
        response_body = b""
        response_truncated = False
        response_incomplete_reason = ""
        response_expected_length: int | None = None
        response_bytes_received: int | None = None
        response_read_error = ""

        while True:
            parsed = urlsplit(current_url)
            if parsed.scheme not in ("http", "https") or not parsed.hostname:
                raise ToolPolicyViolation("Replay URL is not a valid http(s) URL.")
            if hop == 0:
                decision = initial_decision
            else:
                decision = policy.validate_or_raise(
                    current_url, stage="redirect", hop=hop
                )
            connect_host = decision.attempted_ip or (
                decision.resolved_addresses[0] if decision.resolved_addresses else ""
            )
            if not connect_host:
                raise EgressBlocked(
                    f"No validated address available for replay target '{parsed.hostname}'."
                )
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
            path = parsed.path or "/"
            if parsed.query:
                path += "?" + parsed.query
            host_header = parsed.netloc.rsplit("@", 1)[-1]
            outbound_headers = {**current_headers, "Host": host_header}
            connection = pinned_connection(
                parsed.scheme,
                parsed.hostname,
                port,
                connect_host=connect_host,
                timeout=limits.timeout_seconds,
            )
            try:
                connection.request(
                    current_method,
                    path,
                    body=current_body if current_body else None,
                    headers=outbound_headers,
                )
                response = connection.getresponse()
                response_status = response.status
                response_reason = response.reason or ""
                response_headers = list(response.getheaders())
                location = response.getheader("Location")
                if response_status in _REDIRECT_STATUSES and location:
                    next_url = urljoin(current_url, location)
                    if hop >= max_redirects:
                        recorded = policy.record_redirect_block(
                            target=next_url,
                            reason=(
                                "Redirect hop limit exceeded "
                                f"(max {max_redirects})."
                            ),
                            hop=hop + 1,
                        )
                        raise EgressBlocked(
                            f"Redirect hop limit exceeded for '{recorded.attempted_host}' "
                            f"(max {max_redirects}).",
                            decision=recorded,
                        )
                    redirect_chain.append(
                        {
                            "status": response_status,
                            "from": current_url,
                            "to": next_url,
                        }
                    )
                    if response_status == 303 or (
                        response_status in (301, 302) and current_method == "POST"
                    ):
                        current_method = "GET"
                        current_body = b""
                        current_headers = {
                            key: value
                            for key, value in current_headers.items()
                            if key.lower() != "content-type"
                        }
                    current_url = next_url
                    hop += 1
                    continue
                if current_method != "HEAD":
                    read_result = read_response_bounded(
                        response,
                        capture_limit,
                        response_headers=response_headers,
                        stream_all=False,
                    )
                    response_body = read_result.body
                    response_truncated = read_result.size_truncated
                    response_incomplete_reason = read_result.incomplete_reason
                    response_expected_length = read_result.expected_length
                    response_bytes_received = read_result.bytes_received
                    response_read_error = read_result.read_error
                break
            finally:
                connection.close()

        if response_status is None:
            raise ToolExecutionError("Replay completed without an HTTP response.")
        duration_ms = int((time.monotonic() - started) * 1000)
        from apps.traffic.services import capture_exchange

        replay_exchange_record = capture_exchange(
            engagement=engagement,
            method=current_method,
            url=current_url,
            request_headers={
                **current_headers,
                "Host": urlsplit(current_url).netloc.rsplit("@", 1)[-1],
            },
            request_body=current_body,
            status_code=response_status,
            reason_phrase=response_reason,
            response_headers=response_headers,
            response_body=response_body,
            duration_ms=duration_ms,
            source="REPLAY",
            tool_invocation=invocation,
            tool_id="traffic.replay",
            tool_version="1",
            agent_run_id=exchange.agent_run_id,
            task_id=exchange.task_id,
            target=exchange.target,
            endpoint=exchange.endpoint,
            captured_by=actor if getattr(actor, "is_authenticated", False) else None,
            correlation_id=invocation.correlation_id,
            metadata={
                "replayed_from_exchange_id": str(exchange.id),
                "requested_url": source_url,
                "original_method": method,
                "redirect_chain": redirect_chain,
                **({"response_body_read_truncated": True} if response_truncated else {}),
                **(
                    {"response_body_read_incomplete": True}
                    if response_incomplete_reason or response_read_error
                    else {}
                ),
            },
            response_incomplete_reason=response_incomplete_reason,
            response_expected_length=response_expected_length,
            response_bytes_received=response_bytes_received,
            response_read_error=response_read_error,
            storage=storage,
        )
        arguments = {
            **invocation.arguments,
            "replay_exchange_id": str(replay_exchange_record.id),
            "status_code": response_status,
        }
        _finish_invocation(
            invocation,
            status=ToolInvocation.Status.SUCCEEDED,
            egress_audit=egress.to_dict(),
            arguments=arguments,
        )
        correlation_id = str(invocation.correlation_id)
        summary = (
            f"Replayed traffic exchange {exchange.id} as "
            f"{replay_exchange_record.method} {replay_exchange_record.host}"
            f"{replay_exchange_record.path} ({response_status})."
        )
        details = {
            "invocation_id": str(invocation.id),
            "source_exchange_id": str(exchange.id),
            "replay_exchange_id": str(replay_exchange_record.id),
            "method": replay_exchange_record.method,
            "url": replay_exchange_record.url,
            "status_code": response_status,
            "redirect_hop_count": len(redirect_chain),
            "approval_request_id": (
                str(approval_request.id) if approval_request is not None else None
            ),
        }
        with transaction.atomic():
            record_audit_event(
                engagement=engagement,
                actor=actor,
                action=EngagementAuditEvent.Action.TRAFFIC_REPLAYED,
                target_type="traffic_exchange",
                target_id=str(exchange.id),
                summary=summary,
                details=details,
                correlation_id=correlation_id,
            )
            record_event(
                engagement=engagement,
                event_type="traffic.replayed",
                actor=actor,
                payload={**details, "summary": summary},
                correlation_id=correlation_id,
                task_id=invocation.task_id,
                finding_id=invocation.finding_id,
                agent_run_id=invocation.agent_run_id,
            )
        return ReplayResult(
            exchange=replay_exchange_record,
            invocation=invocation,
            status_code=response_status,
            reason_phrase=response_reason,
            response_headers=dict(replay_exchange_record.response_headers or {}),
            response_body=response_body,
            truncated=bool(
                response_truncated or response_incomplete_reason or response_read_error
            ),
            redirect_chain=tuple(redirect_chain),
        )
    except ToolTimeoutError as exc:
        _finish_invocation(
            invocation,
            status=ToolInvocation.Status.TIMED_OUT,
            error_message=str(exc),
            egress_audit=egress.to_dict(),
        )
        raise
    except (ToolPolicyViolation, EgressBlocked) as exc:
        egress_payload = egress.to_dict()
        _finish_invocation(
            invocation,
            status=ToolInvocation.Status.BLOCKED,
            error_message=str(exc),
            egress_audit=egress_payload,
        )
        _record_replay_blocked(
            engagement=engagement,
            actor=actor,
            invocation=invocation,
            exchange=exchange,
            reason=str(exc),
            egress_audit=egress_payload,
        )
        raise
    except TimeoutError as exc:
        error = ToolTimeoutError(f"Traffic replay timed out after {limits.timeout_seconds}s.")
        _finish_invocation(
            invocation,
            status=ToolInvocation.Status.TIMED_OUT,
            error_message=str(error),
            egress_audit=egress.to_dict(),
        )
        raise error from exc
    except ToolExecutionError as exc:
        _finish_invocation(
            invocation,
            status=ToolInvocation.Status.FAILED,
            error_message=str(exc),
            egress_audit=egress.to_dict(),
        )
        raise
    except Exception as exc:
        logger.exception("Traffic replay failed unexpectedly.")
        wrapped = ToolExecutionError(
            f"Traffic replay failed: {type(exc).__name__}: {exc}"
        )
        _finish_invocation(
            invocation,
            status=ToolInvocation.Status.FAILED,
            error_message=str(wrapped),
            egress_audit=egress.to_dict(),
        )
        raise wrapped from exc
