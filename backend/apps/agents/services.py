"""Agent runs, structured collaboration messages, and runtime lifecycle services."""

import hashlib
import json
import logging
import time
import uuid
from datetime import timedelta
from functools import lru_cache
from pathlib import Path

from apps.engagements.audit import record_audit_event
from apps.engagements.models import EngagementAuditEvent
from apps.events.sanitize import sanitize_data, sanitize_text
from apps.events.services import record_event
from apps.tasks.models import Task
from apps.tasks.services import task_snapshot
from django.db import OperationalError, transaction
from django.db.models import Case, F, IntegerField, Value, When
from django.utils import timezone
from jsonschema import Draft202012Validator
from jsonschema import ValidationError as JsonSchemaValidationError
from rest_framework.exceptions import ValidationError

from . import observability
from .models import AgentMessage, AgentRun
from .observation_validation import OBSERVATION_SCHEMA_VERSION

logger = logging.getLogger("metis.agents")

MESSAGE_SCHEMA_PATH = (
    Path(__file__).resolve().parents[3] / "schemas" / "agent-message.schema.json"
)

ACTIVE_RUN_STATUSES = (
    AgentRun.Status.CLAIMED,
    AgentRun.Status.RUNNING,
    AgentRun.Status.WAITING_FOR_INPUT,
    AgentRun.Status.WAITING_FOR_APPROVAL,
)

ACTIVE_TASK_STATUSES = (Task.Status.CLAIMED, Task.Status.RUNNING)


def engagement_execution_stopped(engagement_id) -> bool:
    """Return True when operator emergency stop is active for an engagement."""
    from apps.engagements.models import Engagement

    return Engagement.objects.filter(
        pk=engagement_id, execution_stopped_at__isnull=False
    ).exists()


def _target_concurrency_limit(engagement) -> int:
    policy = engagement.execution_policy if isinstance(engagement.execution_policy, dict) else {}
    try:
        return max(0, int(policy.get("max_concurrent_agent_runs_per_target") or 0))
    except (TypeError, ValueError):
        return 0


def _task_target_keys(task) -> set[str]:
    """Resolve stable target identifiers associated with a task for limits."""
    keys: set[str] = set()
    for identifier in task.targets.values_list("identifier", flat=True):
        if identifier:
            keys.add(str(identifier).strip().lower())
    metadata = task.metadata if isinstance(task.metadata, dict) else {}
    target_ids = []
    if metadata.get("target_id"):
        target_ids.append(str(metadata["target_id"]))
    for value in metadata.get("target_ids") or []:
        if value:
            target_ids.append(str(value))
    if target_ids:
        from apps.targets.models import Target

        for identifier in Target.objects.filter(
            engagement_id=task.engagement_id, pk__in=target_ids
        ).values_list("identifier", flat=True):
            if identifier:
                keys.add(str(identifier).strip().lower())
    return keys


def _target_concurrency_allows(candidate, limit: int) -> bool:
    if limit <= 0:
        return True
    target_keys = _task_target_keys(candidate)
    if not target_keys:
        return True
    active_tasks = (
        Task.objects.filter(
            engagement_id=candidate.engagement_id,
            status__in=ACTIVE_TASK_STATUSES,
        )
        .exclude(pk=candidate.pk)
        .prefetch_related("targets")
    )
    active_count = 0
    for active in active_tasks:
        if target_keys & _task_target_keys(active):
            active_count += 1
            if active_count >= limit:
                return False
    return True

_PRIORITY_ORDER = Case(
    When(priority=Task.Priority.CRITICAL, then=Value(0)),
    When(priority=Task.Priority.HIGH, then=Value(1)),
    When(priority=Task.Priority.MEDIUM, then=Value(2)),
    When(priority=Task.Priority.LOW, then=Value(3)),
    default=Value(4),
    output_field=IntegerField(),
)


def _with_sqlite_lock_retries(callable_, *, max_retries: int = 12):
    """Retry a short write transaction on transient SQLite lock errors.

    SQLite's shared-cache test database raises ``database table is locked``
    (not just ``database is locked``); both are transient for short writes and
    safe to retry because callers re-read state inside a fresh transaction
    (AGENTS.md §3.2).
    """
    for attempt in range(max_retries + 1):
        try:
            return callable_()
        except OperationalError as exc:
            if "locked" not in str(exc).lower() or attempt >= max_retries:
                raise
            time.sleep(min(0.02 * (2**attempt), 0.5))


# --------------------------------------------------------------------- messages


@lru_cache(maxsize=1)
def _message_validator() -> Draft202012Validator:
    schema = json.loads(MESSAGE_SCHEMA_PATH.read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema)


def validate_agent_message(*, message_type: str, schema_version: int, payload: dict) -> None:
    """Validate a structured message envelope and its type-specific payload."""
    try:
        _message_validator().validate(
            {
                "message_type": message_type,
                "schema_version": schema_version,
                "payload": payload,
            }
        )
    except JsonSchemaValidationError as exc:
        field_path = ".".join(str(part) for part in exc.absolute_path) or "payload"
        raise ValidationError(
            {field_path: f"Invalid structured agent message: {exc.message}"}
        ) from exc


def message_to_dict(message: AgentMessage) -> dict:
    return {
        "id": str(message.id),
        "engagement_id": str(message.engagement_id),
        "task_id": str(message.task_id) if message.task_id else None,
        "finding_id": str(message.finding_id) if message.finding_id else None,
        "agent_run_id": str(message.agent_run_id) if message.agent_run_id else None,
        "sender_type": message.sender_type,
        "sender": message.sender_name,
        "recipient_type": message.recipient_type,
        "recipient": message.recipient,
        "recipient_role": message.recipient_role,
        "thread_id": message.thread_id,
        "mentions": list(message.mentions or []),
        "parent_message_id": (
            str(message.parent_message_id) if message.parent_message_id else None
        ),
        "message_type": message.message_type,
        "schema_version": message.schema_version,
        "payload": message.payload,
        "correlation_id": message.correlation_id or None,
        "created_at": message.created_at.isoformat(),
    }


def record_agent_message(
    *,
    engagement,
    message_type: str,
    payload: dict,
    schema_version: int = 1,
    task=None,
    finding_id=None,
    agent_run: AgentRun | None = None,
    sender_type: str = AgentMessage.SenderType.SYSTEM,
    sender_actor=None,
    sender_name: str = "",
    recipient_type: str = AgentMessage.RecipientType.BROADCAST,
    recipient: str = "",
    recipient_role: str = "",
    thread_id: str = "",
    mentions: list[str] | None = None,
    parent_message: AgentMessage | None = None,
    correlation_id: str | None = None,
    dedupe: bool = False,
    additional_events: list[dict] | None = None,
    route_message: bool = True,
) -> AgentMessage:
    """Validate and persist a typed message, emitting a durable outbox event.

    ``dedupe`` suppresses duplicates for the same correlation/message type so
    retries and approval resumes can publish idempotent collaboration messages.
    ``additional_events`` are persisted in the same transaction as the message.
    """
    if task is not None and task.engagement_id != engagement.id:
        raise ValidationError({"task": "Task must belong to the same engagement."})
    if agent_run is not None and agent_run.engagement_id != engagement.id:
        raise ValidationError({"agent_run": "Agent run must belong to the same engagement."})
    if agent_run is not None and task is not None and agent_run.task_id not in (None, task.id):
        raise ValidationError({"agent_run": "Agent run does not match the task."})
    if sender_type not in AgentMessage.SenderType.values:
        raise ValidationError({"sender_type": "Invalid sender type."})
    if recipient_type not in AgentMessage.RecipientType.values:
        raise ValidationError({"recipient_type": "Invalid recipient type."})
    if parent_message is not None and parent_message.engagement_id != engagement.id:
        raise ValidationError(
            {"parent_message": "Parent message must belong to the same engagement."}
        )
    if mentions is None:
        mentions = []
    if not isinstance(mentions, list) or any(
        not isinstance(item, str) or not item.strip() for item in mentions
    ):
        raise ValidationError(
            {"mentions": "Mentions must be a list of non-empty recipient names."}
        )
    clean_mentions = list(
        dict.fromkeys(item.strip()[:80] for item in mentions if item.strip())
    )[:20]
    clean_role = (recipient_role or "").strip()[:40]
    clean_recipient = (recipient or "").strip()[:160]
    if recipient_type == AgentMessage.RecipientType.ROLE:
        if not clean_role:
            clean_role = clean_recipient
        if not clean_role:
            raise ValidationError(
                {"recipient_role": "A recipient role is required for ROLE messages."}
            )
        clean_recipient = clean_recipient or clean_role
    clean_thread = (thread_id or "").strip()[:64]
    if not clean_thread and parent_message is not None:
        clean_thread = parent_message.thread_id or str(parent_message.id)
    if not clean_thread and clean_mentions:
        clean_thread = ""

    clean_payload = sanitize_data(payload)
    if not isinstance(clean_payload, dict):
        clean_payload = {"value": clean_payload}
    validate_agent_message(
        message_type=message_type,
        schema_version=schema_version,
        payload=clean_payload,
    )

    actor = sender_actor if getattr(sender_actor, "is_authenticated", False) else None
    resolved_sender = (sender_name or "").strip()[:160]
    if not resolved_sender:
        if agent_run is not None and agent_run.agent_id:
            resolved_sender = agent_run.agent_id
        elif actor is not None:
            resolved_sender = actor.get_username()
        else:
            resolved_sender = sender_type.lower()

    actual_correlation = str(correlation_id or uuid.uuid4())[:64]

    def persist():
        with transaction.atomic():
            if dedupe:
                existing = (
                    AgentMessage.objects.filter(
                        engagement=engagement,
                        message_type=message_type,
                        correlation_id=actual_correlation,
                    )
                    .order_by("created_at")
                    .first()
                )
                if existing is not None:
                    return existing
            message = AgentMessage.objects.create(
                engagement=engagement,
                task=task,
                finding_id=finding_id,
                agent_run=agent_run,
                sender_type=sender_type,
                sender_actor=actor,
                sender_name=resolved_sender,
                recipient_type=recipient_type,
                recipient=clean_recipient,
                recipient_role=clean_role,
                thread_id=clean_thread,
                mentions=clean_mentions,
                parent_message=parent_message,
                message_type=message_type,
                schema_version=schema_version,
                payload=clean_payload,
                correlation_id=actual_correlation,
            )
            record_event(
                engagement=engagement,
                event_type="agent.message",
                actor=actor,
                payload={
                    "message_id": str(message.id),
                    "message_type": message.message_type,
                    "schema_version": message.schema_version,
                    "sender_type": message.sender_type,
                    "sender": message.sender_name,
                    "recipient_type": message.recipient_type,
                    "recipient": message.recipient,
                    "recipient_role": message.recipient_role,
                    "thread_id": message.thread_id,
                    "mentions": clean_mentions,
                    "parent_message_id": (
                        str(message.parent_message_id)
                        if message.parent_message_id
                        else None
                    ),
                    "payload": message.payload,
                    "summary": f"{message.message_type} from {message.sender_name}",
                },
                correlation_id=actual_correlation,
                task_id=task.id if task is not None else None,
                finding_id=finding_id,
                agent_run_id=agent_run.id if agent_run is not None else None,
            )
            for extra in additional_events or []:
                event_type = str(extra.get("event_type") or "").strip()
                if not event_type:
                    continue
                builder = extra.get("payload_with_message")
                event_payload = (
                    builder(message)
                    if callable(builder)
                    else extra.get("payload")
                )
                record_event(
                    engagement=engagement,
                    event_type=event_type,
                    actor=extra.get("actor", actor),
                    payload=event_payload if isinstance(event_payload, dict) else {},
                    correlation_id=actual_correlation,
                    task_id=task.id if task is not None else None,
                    finding_id=finding_id,
                    agent_run_id=agent_run.id if agent_run is not None else None,
                )
            if route_message:
                from .routing import route_message as route_one
                from .routing import should_route_message

                if should_route_message(message):
                    try:
                        route_one(message=message)
                    except Exception:
                        logger.exception("Failed to route structured agent message.")
            return message

    return _with_sqlite_lock_retries(persist)


def serialize_agent_message(message: AgentMessage) -> dict:
    return message_to_dict(message)


MAX_OBSERVATIONS_PER_RUN = 50
MAX_NORMALIZED_TOOL_OBSERVATIONS = 40


def _derive_observation_summary(observation: dict) -> str:
    """Derive a bounded human-readable summary when the model omitted one."""
    parts: list[str] = []
    for key in ("url", "host", "path", "method"):
        value = observation.get(key)
        if isinstance(value, str) and value.strip():
            parts.append(value.strip()[:300])
            break
    status = observation.get("status_code")
    if isinstance(status, (int, str)) and not isinstance(status, bool):
        parts.append(f"HTTP {status}")
    title = observation.get("title")
    if isinstance(title, str) and title.strip():
        parts.append(f"title={title.strip()[:120]}")
    return " - ".join(parts) if parts else ""


def _observation_rejection_key(
    *, run: AgentRun, scope: str, index: int | None, raw: dict
) -> tuple[str, str]:
    digest = hashlib.sha256(
        json.dumps(sanitize_data(raw), sort_keys=True, default=str).encode("utf-8")
    ).hexdigest()[:16]
    key = f"obs-reject:{run.engagement_id}:{run.id}:{scope}:{index}:{digest}"
    return key[:200], digest


def _record_rejected_observation(
    *,
    run: AgentRun,
    task,
    result: dict,
    raw: dict,
    scope: str,
    index: int | None,
    extra: dict | None = None,
) -> None:
    from .observation_validation import record_observation_rejection

    key, digest = _observation_rejection_key(
        run=run, scope=scope, index=index, raw=raw
    )
    summary = raw.get("summary") if isinstance(raw, dict) else ""
    record_observation_rejection(
        engagement=run.engagement,
        idempotency_key=key,
        reason=str(result.get("reason") or "Observation validation failed."),
        reason_code=str(result.get("reason_code") or "invalid_observation"),
        details={
            "scope": scope,
            "observation_index": index,
            "observation_digest": digest,
            "observation_type": result.get("observation_type"),
            "claim_type": raw.get("claim_type") if isinstance(raw, dict) else None,
            "schema_errors": result.get("schema_errors") or [],
            "summary": sanitize_text(str(summary or "")[:300], max_length=300),
            "task_id": str(run.task_id) if run.task_id else None,
            "agent_run_id": str(run.id),
            **(extra or {}),
        },
        task=task,
        agent_run_id=run.id,
    )


def publish_run_observations(*, run: AgentRun, output: dict) -> list[AgentMessage]:
    """Validate and publish model-supplied observations (#58).

    Model observations are untrusted claims. Each observation must explicitly
    reference captured evidence/tool invocation IDs, pass the versioned schema,
    and verify against deterministic parsing of the referenced tool output.
    Invalid/fabricated claims are rejected with a durable decision/event and
    never attached run-wide evidence or published for materialization.
    """
    from .observation_validation import validate_observation

    structured = output.get("structured_output")
    if not isinstance(structured, dict):
        return []
    raw_observations = structured.get("observations")
    if not isinstance(raw_observations, list):
        return []

    task = run.task if run.task_id else None
    published: list[AgentMessage] = []
    for index, raw in enumerate(raw_observations[:MAX_OBSERVATIONS_PER_RUN]):
        if not isinstance(raw, dict):
            continue
        result = validate_observation(
            engagement=run.engagement,
            raw_payload=raw,
            run=run,
            provenance_context={"source": "model_observation"},
        )
        if not result.get("ok"):
            _record_rejected_observation(
                run=run,
                task=task,
                result=result,
                raw=raw,
                scope="model",
                index=index,
            )
            continue
        payload = result["payload"]
        summary = payload.get("summary") or _derive_observation_summary(payload)
        if not summary:
            _record_rejected_observation(
                run=run,
                task=task,
                result={
                    "reason_code": "missing_summary",
                    "reason": "Observation has no summary and none could be derived.",
                    "observation_type": payload.get("observation_type"),
                },
                raw=raw,
                scope="model",
                index=index,
            )
            continue
        payload["summary"] = sanitize_text(str(summary), max_length=2000)
        evidence_refs = list(payload.get("evidence_refs") or [])
        invocation_ids = list(payload.get("tool_invocation_ids") or [])
        observation_correlation = f"{run.correlation_id}:obs:{index}"[:64]
        message = record_agent_message(
            engagement=run.engagement,
            message_type=AgentMessage.MessageType.OBSERVATION,
            payload=payload,
            task=task,
            agent_run=run,
            sender_type=AgentMessage.SenderType.AGENT,
            sender_name=run.agent_id or "agent",
            recipient_type=AgentMessage.RecipientType.BROADCAST,
            correlation_id=observation_correlation,
            dedupe=True,
            additional_events=[
                {
                    "event_type": "observation.created",
                    "payload_with_message": lambda message, payload=payload, index=index, evidence_refs=evidence_refs, invocation_ids=invocation_ids: {
                        "kind": "observation",
                        "message_id": str(message.id),
                        "summary": payload["summary"],
                        "title": payload["summary"][:200],
                        "observation": payload,
                        "evidence_refs": evidence_refs,
                        "tool_invocation_ids": invocation_ids,
                        "task_id": str(run.task_id) if run.task_id else None,
                        "agent_run_id": str(run.id),
                        "agent_id": run.agent_id,
                        "observation_index": index,
                    },
                }
            ],
        )
        published.append(message)
    return published


def publish_tool_observations(
    *, run: AgentRun, normalized: dict, evidence_refs: list[str] | None = None
) -> list[AgentMessage]:
    """Publish deterministic normalized tool records as verified observations.

    Raw output remains the immutable evidence artifact; each normalized record
    is schema-validated and verified against the captured rollout of its tool
    invocation, carries parser/tool/evidence-hash provenance, and is idempotent
    per invocation and record index (#57, #58).
    """
    from .observation_validation import infer_observation_type, validate_observation

    if not isinstance(normalized, dict):
        return []
    raw_records = normalized.get("observation_records")
    if not isinstance(raw_records, list):
        raw_records = []
    captured_refs = sorted(
        {str(ref) for ref in (evidence_refs or []) if isinstance(ref, str) and ref}
    )[:20]
    invocation_id = str(normalized.get("invocation_id") or "")
    if not invocation_id:
        return []
    provenance_base = sanitize_data(
        {
            "task_id": str(run.task_id) if run.task_id else None,
            "agent_run_id": str(run.id),
            "agent_id": run.agent_id,
            "agent_version": run.agent_version,
            "tool_id": str(normalized.get("tool_id") or ""),
            "tool_version": str(normalized.get("tool_version") or ""),
            "catalog_commit_hash": str(
                normalized.get("catalog_commit_hash") or ""
            ),
            "invocation_id": invocation_id,
            "parser_version": str(normalized.get("parser_version") or ""),
            "parse_status": str(normalized.get("parse_status") or ""),
            "truncated": bool(normalized.get("truncated")),
        }
    )
    task = run.task if run.task_id else None
    published: list[AgentMessage] = []

    def publish_candidate(candidate: dict, *, index: int, suffix: str):
        result = validate_observation(
            engagement=run.engagement,
            raw_payload=candidate,
            run=run,
            provenance_context={"source": "tool_parser"},
        )
        if not result.get("ok"):
            _record_rejected_observation(
                run=run,
                task=task,
                result=result,
                raw=candidate,
                scope=f"tool:{invocation_id}:{suffix}",
                index=index,
                extra={"invocation_id": invocation_id},
            )
            return None
        payload = result["payload"]
        payload["provenance"] = {
            **provenance_base,
            **(payload.get("provenance") or {}),
        }
        summary = payload.get("summary") or _derive_observation_summary(payload)
        if not summary:
            _record_rejected_observation(
                run=run,
                task=task,
                result={
                    "reason_code": "missing_summary",
                    "reason": "Normalized observation has no summary.",
                    "observation_type": payload.get("observation_type"),
                },
                raw=candidate,
                scope=f"tool:{invocation_id}:{suffix}",
                index=index,
                extra={"invocation_id": invocation_id},
            )
            return None
        payload["summary"] = sanitize_text(str(summary), max_length=2000)
        payload["evidence_refs"] = list(payload.get("evidence_refs") or [])
        payload["tool_invocation_ids"] = [invocation_id]
        from .observation_extract import extract_observation_facts

        extracted = extract_observation_facts(payload)
        if extracted:
            payload["extracted"] = extracted
        correlation_id = hashlib.sha256(
            f"{run.correlation_id}:tool:{invocation_id}:{suffix}".encode()
        ).hexdigest()[:64]
        message = record_agent_message(
            engagement=run.engagement,
            message_type=AgentMessage.MessageType.OBSERVATION,
            payload=payload,
            task=task,
            agent_run=run,
            sender_type=AgentMessage.SenderType.AGENT,
            sender_name=run.agent_id or "agent",
            recipient_type=AgentMessage.RecipientType.BROADCAST,
            correlation_id=correlation_id,
            dedupe=True,
            additional_events=[
                {
                    "event_type": "observation.created",
                    "payload_with_message": lambda message, payload=payload, index=index: {
                        "kind": "observation",
                        "message_id": str(message.id),
                        "summary": payload["summary"],
                        "title": payload["summary"][:200],
                        "observation": payload,
                        "evidence_refs": list(payload.get("evidence_refs") or []),
                        "tool_invocation_ids": [invocation_id],
                        "parser_version": payload["provenance"].get(
                            "parser_version", ""
                        ),
                        "provenance": payload["provenance"],
                        "task_id": str(run.task_id) if run.task_id else None,
                        "agent_run_id": str(run.id),
                        "agent_id": run.agent_id,
                        "observation_index": index,
                    },
                }
            ],
        )
        published.append(message)
        return message

    for index, raw in enumerate(
        raw_records[:MAX_NORMALIZED_TOOL_OBSERVATIONS]
    ):
        if not isinstance(raw, dict):
            continue
        clean = sanitize_data(raw)
        if not isinstance(clean, dict):
            continue
        candidate = dict(clean)
        candidate.setdefault("schema_version", OBSERVATION_SCHEMA_VERSION)
        candidate["observation_type"] = infer_observation_type(candidate)
        candidate["claim_type"] = "observed"
        if not candidate.get("summary"):
            candidate["summary"] = _derive_observation_summary(candidate)
        candidate["evidence_refs"] = captured_refs
        candidate["tool_invocation_ids"] = [invocation_id]
        publish_candidate(candidate, index=index, suffix=str(index))

    if not raw_records and normalized.get("parse_status") in ("error", "empty"):
        warnings = [
            str(item)[:200]
            for item in (normalized.get("warnings") or [])
            if isinstance(item, str) and item.strip()
        ][:5]
        stderr_summary = sanitize_text(
            str(normalized.get("stderr_summary") or ""), max_length=300
        )
        exit_code = normalized.get("exit_code")
        parse_status = normalized.get("parse_status") or "error"
        detail = warnings[0] if warnings else stderr_summary
        if not detail and exit_code not in (0, None):
            detail = f"exit code {exit_code}"
        if not detail:
            detail = "tool returned no parseable records"
        limitation = {
            "schema_version": OBSERVATION_SCHEMA_VERSION,
            "observation_type": "limitation_error",
            "claim_type": "limitation",
            "summary": sanitize_text(
                f"Tool '{normalized.get('tool_id') or ''}' produced no parseable "
                f"records ({parse_status}): {detail}",
                max_length=2000,
            ),
            "warnings": warnings,
            "parse_status": parse_status,
            "truncated": bool(normalized.get("truncated")),
            "evidence_refs": captured_refs,
            "tool_invocation_ids": [invocation_id],
            "provenance": provenance_base,
        }
        publish_candidate(
            limitation, index=MAX_NORMALIZED_TOOL_OBSERVATIONS, suffix="limitation"
        )
    return published


# ---------------------------------------------------------------- task claiming


def _record_task_transition(
    *,
    task: Task,
    before_status: str,
    action: str,
    event_type: str,
    summary: str,
    rationale: str,
    correlation_id: str,
    actor=None,
    extra: dict | None = None,
) -> None:
    after = task_snapshot(task)
    before = {**after, "status": before_status}
    details = {
        "task_id": str(task.id),
        "before": before,
        "after": after,
        "changed_fields": ["status"] if before_status != task.status else [],
        **(extra or {}),
    }
    record_audit_event(
        engagement=task.engagement,
        actor=actor,
        action=action,
        target_type="task",
        target_id=str(task.id),
        summary=summary,
        details=details,
        rationale=rationale,
        correlation_id=correlation_id,
    )
    record_event(
        engagement=task.engagement,
        event_type=event_type,
        actor=actor,
        payload={**details, "summary": summary},
        correlation_id=correlation_id,
        task_id=task.id,
    )


def claim_next_task(
    *,
    worker_id: str,
    lease_seconds: float | None = None,
    max_per_engagement: int = 1,
    max_per_agent: int | None = None,
    max_for_worker: int | None = None,
    now=None,
    max_lock_retries: int = 8,
) -> tuple[Task, AgentRun] | None:
    """Atomically claim the next eligible queued task for a worker.

    Eligibility requires an ACTIVE engagement, a QUEUED task, and all
    dependencies COMPLETED. The conditional status update guarantees only one
    worker can win a claim; a unique (task, attempt) constraint protects run
    rows as a second line of defense. Transient SQLite lock errors are retried
    with bounded backoff (AGENTS.md §3.2).
    """
    if not worker_id:
        raise ValueError("worker_id is required")
    if max_per_engagement < 1:
        raise ValueError("max_per_engagement must be at least 1")
    if max_per_agent is not None and max_per_agent < 1:
        raise ValueError("max_per_agent must be at least 1")

    return _with_sqlite_lock_retries(
        lambda: _claim_next_task_once(
            worker_id=worker_id,
            lease_seconds=lease_seconds,
            max_per_engagement=max_per_engagement,
            max_per_agent=max_per_agent,
            max_for_worker=max_for_worker,
            now=now,
        ),
        max_retries=max_lock_retries,
    )


def claim_next_resumable_run(
    *,
    worker_id: str,
    lease_seconds: float | None = None,
    max_per_engagement: int = 1,
    max_per_agent: int | None = None,
    max_for_worker: int | None = None,
    now=None,
    max_lock_retries: int = 8,
) -> tuple[Task, AgentRun] | None:
    """Atomically claim a run resumed after a human approval decision.

    Approval-gated runs pause in ``WAITING_FOR_APPROVAL``. Once approved the
    approval service moves them to ``RUNNING`` with no lease; a worker claims
    the exact paused run, re-validates the action-bound approval through
    ``ToolExecutor``, and continues the conversation.
    """
    if not worker_id:
        raise ValueError("worker_id is required")
    if max_per_engagement < 1:
        raise ValueError("max_per_engagement must be at least 1")
    if max_per_agent is not None and max_per_agent < 1:
        raise ValueError("max_per_agent must be at least 1")

    return _with_sqlite_lock_retries(
        lambda: _claim_next_resumable_run_once(
            worker_id=worker_id,
            lease_seconds=lease_seconds,
            max_per_engagement=max_per_engagement,
            max_per_agent=max_per_agent,
            max_for_worker=max_for_worker,
            now=now,
        ),
        max_retries=max_lock_retries,
    )


def _claim_next_resumable_run_once(
    *,
    worker_id: str,
    lease_seconds: float | None,
    max_per_engagement: int,
    max_per_agent: int | None,
    max_for_worker: int | None,
    now,
) -> tuple[Task, AgentRun] | None:
    from apps.approvals.models import ApprovalRequest

    stamp = now or timezone.now()
    with transaction.atomic():
        if max_for_worker is not None:
            worker_active = Task.objects.filter(
                claimed_by=worker_id,
                status__in=ACTIVE_TASK_STATUSES,
            ).count()
            if worker_active >= max_for_worker:
                return None

        candidates = (
            AgentRun.objects.select_related("task", "engagement")
            .filter(
                status=AgentRun.Status.RUNNING,
                lease_expires_at__isnull=True,
            )
            .order_by("started_at", "id")[:50]
        )
        for run in candidates:
            task = run.task
            if task is None or task.status != Task.Status.RUNNING:
                continue
            if task.engagement.status != "ACTIVE":
                continue
            if getattr(task.engagement, "execution_stopped_at", None) is not None:
                continue
            pending = (run.metadata or {}).get("pending_approval")
            if not isinstance(pending, dict):
                continue
            approval_id = pending.get("approval_request_id")
            if not approval_id:
                continue
            approval = ApprovalRequest.objects.filter(
                pk=approval_id,
                engagement_id=run.engagement_id,
                agent_run_id=run.id,
                status=ApprovalRequest.Status.APPROVED,
            ).first()
            if approval is None:
                continue
            engagement_active = (
                Task.objects.filter(
                    engagement_id=run.engagement_id,
                    status__in=ACTIVE_TASK_STATUSES,
                )
                .exclude(pk=task.pk)
                .count()
            )
            if engagement_active >= max_per_engagement:
                continue
            if max_per_agent is not None and task.assigned_agent:
                agent_active = (
                    Task.objects.filter(
                        assigned_agent=task.assigned_agent,
                        status__in=ACTIVE_TASK_STATUSES,
                    )
                    .exclude(pk=task.pk)
                    .count()
                )
                if agent_active >= max_per_agent:
                    continue
            if not _target_concurrency_allows(
                task, _target_concurrency_limit(task.engagement)
            ):
                continue
            lease = lease_seconds or float(task.timeout_seconds or 300) + 60.0
            expires = stamp + timedelta(seconds=lease)
            updated = AgentRun.objects.filter(
                pk=run.pk,
                status=AgentRun.Status.RUNNING,
                lease_expires_at__isnull=True,
            ).update(
                lease_expires_at=expires,
                worker_id=worker_id,
                updated_at=stamp,
            )
            if updated != 1:
                continue
            Task.objects.filter(pk=task.pk).update(
                claimed_by=worker_id,
                lease_expires_at=expires,
                last_heartbeat_at=stamp,
                updated_at=stamp,
            )
            task.refresh_from_db()
            run.refresh_from_db()
            record_event(
                engagement=task.engagement,
                event_type="agent_run.resumed",
                payload={
                    "run_id": str(run.id),
                    "task_id": str(task.id),
                    "worker_id": worker_id,
                    "approval_request_id": str(approval.id),
                    "summary": (
                        f"Resuming agent run for task '{task.title}' after approval."
                    ),
                },
                correlation_id=str(run.correlation_id),
                task_id=task.id,
                agent_run_id=run.id,
            )
            return task, run
    return None


def _claim_next_task_once(
    *,
    worker_id: str,
    lease_seconds: float | None,
    max_per_engagement: int,
    max_per_agent: int | None,
    max_for_worker: int | None,
    now,
) -> tuple[Task, AgentRun] | None:
    stamp = now or timezone.now()

    with transaction.atomic():
        if max_for_worker is not None:
            worker_active = Task.objects.filter(
                claimed_by=worker_id,
                status__in=ACTIVE_TASK_STATUSES,
            ).count()
            if worker_active >= max_for_worker:
                return None

        candidates = (
            Task.objects.select_related("engagement")
            .filter(
                status=Task.Status.QUEUED,
                engagement__status="ACTIVE",
                engagement__execution_stopped_at__isnull=True,
            )
            .annotate(priority_rank=_PRIORITY_ORDER)
            .order_by("priority_rank", "created_at", "id")[:200]
        )
        for candidate in candidates:
            if candidate.depends_on.exclude(status=Task.Status.COMPLETED).exists():
                continue
            engagement_active = Task.objects.filter(
                engagement_id=candidate.engagement_id,
                status__in=ACTIVE_TASK_STATUSES,
            ).count()
            if engagement_active >= max_per_engagement:
                continue
            if max_per_agent is not None and candidate.assigned_agent:
                agent_active = Task.objects.filter(
                    assigned_agent=candidate.assigned_agent,
                    status__in=ACTIVE_TASK_STATUSES,
                ).count()
                if agent_active >= max_per_agent:
                    continue
            if not _target_concurrency_allows(
                candidate, _target_concurrency_limit(candidate.engagement)
            ):
                continue

            lease = lease_seconds or float(candidate.timeout_seconds or 300) + 60.0
            updated = Task.objects.filter(
                pk=candidate.pk,
                status=Task.Status.QUEUED,
            ).update(
                status=Task.Status.CLAIMED,
                claimed_by=worker_id,
                claimed_at=stamp,
                lease_expires_at=stamp + timedelta(seconds=lease),
                attempt_count=F("attempt_count") + 1,
                updated_at=stamp,
            )
            if updated != 1:
                continue

            task = Task.objects.select_related("engagement").get(pk=candidate.pk)
            correlation_id = str(uuid.uuid4())
            run = AgentRun.objects.create(
                engagement=task.engagement,
                task=task,
                agent_id=task.assigned_agent,
                status=AgentRun.Status.CLAIMED,
                attempt_number=task.attempt_count,
                worker_id=worker_id,
                correlation_id=correlation_id,
                lease_expires_at=task.lease_expires_at,
                metadata={
                    "worker_id": worker_id,
                    "lease_seconds": lease,
                    "max_retries": task.max_retries,
                    "timeout_seconds": task.timeout_seconds,
                    "prior_attempts": task.attempt_count - 1,
                },
            )
            _record_task_transition(
                task=task,
                before_status=Task.Status.QUEUED,
                action=EngagementAuditEvent.Action.TASK_CLAIMED,
                event_type="task.claimed",
                summary=f"Claimed task '{task.title}' (attempt {task.attempt_count}).",
                rationale=f"Claimed by worker {worker_id}.",
                correlation_id=correlation_id,
                extra={
                    "agent_run_id": str(run.id),
                    "attempt_number": task.attempt_count,
                    "worker_id": worker_id,
                },
            )
            return task, run
    return None


def mark_run_running(
    *,
    run: AgentRun,
    metadata: dict | None = None,
    lease_seconds: float | None = None,
    agent_id: str | None = None,
    agent_version: str | None = None,
    agent_commit_hash: str | None = None,
    agent_role: str | None = None,
    provider: str | None = None,
    model: str | None = None,
    now=None,
) -> AgentRun:
    """Move a claimed run/task to RUNNING and record provenance metadata."""
    run_pk = run.pk

    def mark():
        stamp = now or timezone.now()
        with transaction.atomic():
            run = AgentRun.objects.select_for_update().select_related("task", "engagement").get(pk=run_pk)
            task = Task.objects.select_for_update().get(pk=run.task_id)
            if task.status == Task.Status.CANCELLED or run.status == AgentRun.Status.CANCELLED:
                run.status = AgentRun.Status.CANCELLED
                run.finished_at = stamp
                run.save(update_fields=["status", "finished_at", "updated_at"])
                return run
            if task.status != Task.Status.CLAIMED:
                raise ValueError(f"Task {task.id} is {task.status}, expected CLAIMED.")

            lease = lease_seconds or float(task.timeout_seconds or 300) + 60.0
            task.status = Task.Status.RUNNING
            task.lease_expires_at = stamp + timedelta(seconds=lease)
            task.save(update_fields=["status", "lease_expires_at", "updated_at"])
            run.status = AgentRun.Status.RUNNING
            run.started_at = stamp
            run.lease_expires_at = task.lease_expires_at
            if agent_id is not None:
                run.agent_id = agent_id
            if agent_version is not None:
                run.agent_version = agent_version
            if agent_commit_hash is not None:
                run.agent_commit_hash = agent_commit_hash
            if agent_role is not None:
                run.agent_role = agent_role
            if provider is not None:
                run.provider = provider
            if model is not None:
                run.model = model
            if metadata:
                run.metadata = {**(run.metadata or {}), **sanitize_data(metadata)}
            run.save(
                update_fields=[
                    "status",
                    "started_at",
                    "lease_expires_at",
                    "metadata",
                    "agent_id",
                    "agent_version",
                    "agent_commit_hash",
                    "agent_role",
                    "provider",
                    "model",
                    "updated_at",
                ]
            )
            correlation_id = str(run.correlation_id)
            _record_task_transition(
                task=task,
                before_status=Task.Status.CLAIMED,
                action=EngagementAuditEvent.Action.TASK_STATUS_CHANGED,
                event_type="task.status_changed",
                summary=f"Started task '{task.title}' (attempt {run.attempt_number}).",
                rationale=f"Agent run {run.id} started by {run.worker_id}.",
                correlation_id=correlation_id,
                extra={"agent_run_id": str(run.id), "attempt_number": run.attempt_number},
            )
            record_event(
                engagement=task.engagement,
                event_type="agent_run.started",
                payload={
                    "run_id": str(run.id),
                    "task_id": str(task.id),
                    "agent_id": run.agent_id,
                    "agent_version": run.agent_version,
                    "provider": run.provider,
                    "model": run.model,
                    "attempt_number": run.attempt_number,
                    "summary": f"Agent run started for task '{task.title}'.",
                },
                correlation_id=correlation_id,
                task_id=task.id,
                agent_run_id=run.id,
            )
            run.task = task
            return run

    return _with_sqlite_lock_retries(mark)


def _finish_run(
    *,
    run_id,
    run_status: str,
    event_type: str,
    outcome: str,
    output: dict | None = None,
    usage: dict | None = None,
    error_message: str = "",
    retryable: bool = False,
    metrics: dict | None = None,
    latency_ms: int | None = None,
    now=None,
) -> AgentRun:
    def finish():
        stamp = now or timezone.now()
        with transaction.atomic():
            run = AgentRun.objects.select_for_update().select_related("task", "engagement").get(pk=run_id)
            task = Task.objects.select_for_update().get(pk=run.task_id)
            correlation_id = str(run.correlation_id)
            error_text = sanitize_text(error_message or "", max_length=4000)

            if run.status not in ACTIVE_RUN_STATUSES:
                # The operator stop path (or another terminal transition) already
                # settled this run; never overwrite it or re-run work (#53).
                return run
            if engagement_execution_stopped(task.engagement_id) or task.status == Task.Status.PAUSED:
                # Preserve the explicit PAUSED task state; restarting the run
                # must wait for a controlled resume that requeues the task.
                run.status = AgentRun.Status.INTERRUPTED
                run.finished_at = stamp
                run.error_message = error_text or "Engagement execution stopped."
                run.save(
                    update_fields=[
                        "status",
                        "finished_at",
                        "error_message",
                        "updated_at",
                    ]
                )
                return run

            run.status = run_status
            run.finished_at = stamp
            run.error_message = error_text
            update_fields = [
                "status",
                "finished_at",
                "error_message",
                "updated_at",
            ]
            if output is not None:
                run.output = sanitize_data(output)
                update_fields.append("output")
            if usage is not None:
                run.usage = sanitize_data(usage)
                counts = observability.extract_token_counts(run.usage)
                run.prompt_tokens = counts["prompt"]
                run.completion_tokens = counts["completion"]
                run.total_tokens = counts["total"]
                run.estimated_cost_usd = observability.estimate_cost(
                    provider=run.provider,
                    model=run.model,
                    prompt_tokens=counts["prompt"],
                    completion_tokens=counts["completion"],
                )
                update_fields.extend(
                    [
                        "usage",
                        "prompt_tokens",
                        "completion_tokens",
                        "total_tokens",
                        "estimated_cost_usd",
                    ]
                )
            if latency_ms is not None:
                run.latency_ms = int(latency_ms)
                update_fields.append("latency_ms")
            if metrics:
                merged_metrics = dict(run.metrics or {})
                for key, value in sanitize_data(metrics).items():
                    if key in (
                        "provider_calls",
                        "tool_calls",
                        "retries",
                        "rate_limits",
                        "errors",
                    ) and isinstance(value, dict) and isinstance(merged_metrics.get(key), dict):
                        target = dict(merged_metrics[key])
                        target.update(value)
                        merged_metrics[key] = target
                    else:
                        merged_metrics[key] = value
                rates = observability.pricing_for(run.provider, run.model)
                merged_metrics["pricing"] = {
                    "input_per_million": str(
                        rates["input_per_token"] * 1_000_000
                    ),
                    "output_per_million": str(
                        rates["output_per_token"] * 1_000_000
                    ),
                    "source": rates["source"],
                }
                run.metrics = merged_metrics
                update_fields.append("metrics")
            run.save(update_fields=list(dict.fromkeys(update_fields)))

            if task.status == Task.Status.CANCELLED:
                # A human cancelled the task while the provider call was in flight.
                was_active = run.status != AgentRun.Status.CANCELLED
                if was_active:
                    run.status = AgentRun.Status.CANCELLED
                    run.error_message = run.error_message or "Task was cancelled."
                    run.save(update_fields=["status", "error_message", "updated_at"])
                record_event(
                    engagement=task.engagement,
                    event_type="agent_run.cancelled",
                    payload={
                        "run_id": str(run.id),
                        "task_id": str(task.id),
                        "status": run.status,
                        "error": run.error_message,
                        "summary": f"Agent run cancelled for task '{task.title}'.",
                    },
                    correlation_id=correlation_id,
                    task_id=task.id,
                    agent_run_id=run.id,
                )
                return run

            before_status = task.status
            will_retry = retryable and task.attempt_count <= task.max_retries
            if run_status == AgentRun.Status.COMPLETED:
                task.status = Task.Status.COMPLETED
                task.claimed_by = ""
                task.lease_expires_at = None
                task.save(update_fields=["status", "claimed_by", "lease_expires_at", "updated_at"])
                summary = f"Completed task '{task.title}' (attempt {run.attempt_number})."
                action = EngagementAuditEvent.Action.TASK_STATUS_CHANGED
                next_event_type = "task.status_changed"
                rationale = f"Agent run {run.id} completed successfully."
            elif will_retry:
                task.status = Task.Status.QUEUED
                task.claimed_by = ""
                task.claimed_at = None
                task.lease_expires_at = None
                task.save(
                    update_fields=[
                        "status",
                        "claimed_by",
                        "claimed_at",
                        "lease_expires_at",
                        "updated_at",
                    ]
                )
                summary = (
                    f"Requeued task '{task.title}' after attempt {run.attempt_number} "
                    f"({outcome})."
                )
                action = EngagementAuditEvent.Action.TASK_RETRY_SCHEDULED
                next_event_type = "task.retry_scheduled"
                rationale = (
                    f"Attempt {run.attempt_number} of {task.max_retries + 1} failed: "
                    f"{error_text or outcome}."
                )
            else:
                task.status = Task.Status.FAILED
                task.claimed_by = ""
                task.lease_expires_at = None
                task.save(update_fields=["status", "claimed_by", "lease_expires_at", "updated_at"])
                summary = f"Task '{task.title}' failed after attempt {run.attempt_number} ({outcome})."
                action = EngagementAuditEvent.Action.TASK_STATUS_CHANGED
                next_event_type = "task.status_changed"
                rationale = error_text or f"Agent run ended with {outcome}."

            _record_task_transition(
                task=task,
                before_status=before_status,
                action=action,
                event_type=next_event_type,
                summary=summary,
                rationale=rationale,
                correlation_id=correlation_id,
                extra={
                    "agent_run_id": str(run.id),
                    "attempt_number": run.attempt_number,
                    "outcome": outcome,
                    "will_retry": will_retry,
                },
            )
            record_event(
                engagement=task.engagement,
                event_type=event_type,
                payload={
                    "run_id": str(run.id),
                    "task_id": str(task.id),
                    "status": run.status,
                    "attempt_number": run.attempt_number,
                    "will_retry": will_retry,
                    "output": run.output,
                    "usage": run.usage,
                    "prompt_tokens": run.prompt_tokens,
                    "completion_tokens": run.completion_tokens,
                    "total_tokens": run.total_tokens,
                    "estimated_cost_usd": str(run.estimated_cost_usd),
                    "latency_ms": run.latency_ms,
                    "error": run.error_message,
                    "summary": summary,
                },
                correlation_id=correlation_id,
                task_id=task.id,
                agent_run_id=run.id,
            )
            return run

    result = _with_sqlite_lock_retries(finish)
    if result is not None:
        try:
            observability.evaluate_budget(
                result.engagement, trigger=f"run_{run_status.lower()}"
            )
        except Exception:
            logger.exception("Failed to evaluate engagement budget after run finish.")
    return result


def complete_run(
    *,
    run_id,
    output: dict | None = None,
    usage: dict | None = None,
    metrics: dict | None = None,
    latency_ms: int | None = None,
) -> AgentRun:
    return _finish_run(
        run_id=run_id,
        run_status=AgentRun.Status.COMPLETED,
        event_type="agent_run.completed",
        outcome="completed",
        output=output or {},
        usage=usage or {},
        metrics=metrics,
        latency_ms=latency_ms,
    )


def fail_run(
    *,
    run_id,
    error_message: str,
    output: dict | None = None,
    usage: dict | None = None,
    metrics: dict | None = None,
    latency_ms: int | None = None,
) -> AgentRun:
    return _finish_run(
        run_id=run_id,
        run_status=AgentRun.Status.FAILED,
        event_type="agent_run.failed",
        outcome="failed",
        output=output or {},
        usage=usage,
        error_message=error_message,
        retryable=True,
        metrics=metrics,
        latency_ms=latency_ms,
    )


def timeout_run(
    *,
    run_id,
    error_message: str = "Agent run timed out.",
    usage: dict | None = None,
    metrics: dict | None = None,
    latency_ms: int | None = None,
) -> AgentRun:
    return _finish_run(
        run_id=run_id,
        run_status=AgentRun.Status.TIMED_OUT,
        event_type="agent_run.timed_out",
        outcome="timed out",
        error_message=error_message,
        retryable=True,
        usage=usage,
        metrics=metrics,
        latency_ms=latency_ms,
    )


def cancel_run(
    *,
    run_id,
    error_message: str = "Task was cancelled.",
    usage: dict | None = None,
    metrics: dict | None = None,
    latency_ms: int | None = None,
) -> AgentRun:
    return _finish_run(
        run_id=run_id,
        run_status=AgentRun.Status.CANCELLED,
        event_type="agent_run.cancelled",
        outcome="cancelled",
        error_message=error_message,
        retryable=False,
        usage=usage,
        metrics=metrics,
        latency_ms=latency_ms,
    )


def interrupt_run(
    *,
    run_id,
    reason: str = "Worker interrupted.",
    usage: dict | None = None,
    metrics: dict | None = None,
    latency_ms: int | None = None,
) -> AgentRun:
    return _finish_run(
        run_id=run_id,
        run_status=AgentRun.Status.INTERRUPTED,
        event_type="agent_run.interrupted",
        outcome="interrupted",
        error_message=reason,
        retryable=True,
        usage=usage,
        metrics=metrics,
        latency_ms=latency_ms,
    )


def recover_stale_runs(*, now=None, limit: int = 100) -> list[str]:
    """Detect expired leases from crashed/restarted workers and requeue tasks."""
    stamp = now or timezone.now()
    stale_ids = list(
        AgentRun.objects.filter(
            status__in=ACTIVE_RUN_STATUSES,
            lease_expires_at__lt=stamp,
        )
        .order_by("lease_expires_at")
        .values_list("id", flat=True)[:limit]
    )
    interrupted = []
    for run_id in stale_ids:
        run = AgentRun.objects.filter(pk=run_id).first()
        if run is None or run.status not in ACTIVE_RUN_STATUSES:
            continue
        interrupt_run(
            run_id=run_id,
            reason="Worker lease expired; run interrupted and task recovered.",
        )
        interrupted.append(str(run_id))
    return interrupted


def renew_leases(*, worker_id: str, run_ids: list, lease_seconds: float, now=None) -> int:
    """Refresh leases for currently executing runs owned by a worker."""
    if not run_ids:
        return 0
    stamp = now or timezone.now()
    expires = stamp + timedelta(seconds=lease_seconds)
    run_ids = list(run_ids)

    def renew():
        with transaction.atomic():
            run_count = AgentRun.objects.filter(
                id__in=run_ids,
                worker_id=worker_id,
                status__in=ACTIVE_RUN_STATUSES,
            ).update(lease_expires_at=expires, updated_at=stamp)
            task_ids = list(
                AgentRun.objects.filter(
                    id__in=run_ids,
                    worker_id=worker_id,
                    status__in=ACTIVE_RUN_STATUSES,
                ).values_list("task_id", flat=True)
            )
            Task.objects.filter(
                id__in=[task_id for task_id in task_ids if task_id],
                claimed_by=worker_id,
                status__in=ACTIVE_TASK_STATUSES,
            ).update(lease_expires_at=expires, last_heartbeat_at=stamp)
            return run_count

    return _with_sqlite_lock_retries(renew)


def record_run_progress(
    *,
    run: AgentRun,
    summary: str,
    progress: dict | None = None,
) -> AgentMessage:
    """Publish a structured progress/status message and outbox event for a run."""
    payload = {"summary": summary, **(progress or {})}
    return record_agent_message(
        engagement=run.engagement,
        message_type=AgentMessage.MessageType.TASK_STATUS,
        payload={
            "task_id": str(run.task_id),
            "status": run.task.status,
            **payload,
        },
        task=run.task,
        agent_run=run,
        sender_type=AgentMessage.SenderType.AGENT,
        sender_name=run.agent_id or "agent",
        recipient_type=AgentMessage.RecipientType.BROADCAST,
        correlation_id=str(run.correlation_id),
    )


# --------------------------------------------------------------- message inbox (#27)

ACTIONABLE_MESSAGE_TYPES = (
    AgentMessage.MessageType.QUESTION,
    AgentMessage.MessageType.EVIDENCE_REQUEST,
    AgentMessage.MessageType.CHALLENGE,
    AgentMessage.MessageType.APPROVAL_REQUEST,
)

REPLY_MESSAGE_TYPE_BY_PARENT = {
    AgentMessage.MessageType.QUESTION: AgentMessage.MessageType.DECISION,
    AgentMessage.MessageType.EVIDENCE_REQUEST: AgentMessage.MessageType.DECISION,
    AgentMessage.MessageType.CHALLENGE: AgentMessage.MessageType.DECISION,
    AgentMessage.MessageType.APPROVAL_REQUEST: AgentMessage.MessageType.APPROVAL_RESULT,
}


def mark_message_read(*, message: AgentMessage, user, read: bool = True):
    """Set per-user read/unread state for a message; idempotent."""
    from .models import MessageInboxState

    if not getattr(user, "is_authenticated", False):
        raise ValidationError({"user": "An authenticated user is required."})
    if message.engagement_id != getattr(user, "engagement_id", message.engagement_id):
        pass
    with transaction.atomic():
        state, _ = MessageInboxState.objects.get_or_create(
            message=message,
            user=user,
            defaults={"engagement": message.engagement},
        )
        state.engagement = message.engagement
        state.read_at = timezone.now() if read else None
        state.save(update_fields=["engagement", "read_at", "updated_at"])
    return state


def unread_count_for_user(*, engagement, user) -> int:


    return (
        AgentMessage.objects.filter(
            engagement=engagement,
            message_type__in=ACTIONABLE_MESSAGE_TYPES,
        )
        .exclude(sender_type=AgentMessage.SenderType.HUMAN)
        .exclude(
            inbox_states__user=user,
            inbox_states__read_at__isnull=False,
        )
        .count()
    )


def record_human_reply(
    *,
    parent: AgentMessage,
    actor,
    payload: dict,
    message_type: str | None = None,
    idempotency_key: str | None = None,
    rationale: str = "",
) -> AgentMessage:
    """Validate and persist a structured human reply to an actionable message.

    Replies are persisted as structured messages in the same thread, with
    parent/task/finding links preserved. Approval requests are delegated to
    the action-bound approvals service so no approval state is bypassed.
    """
    if parent.message_type not in ACTIONABLE_MESSAGE_TYPES:
        raise ValidationError(
            {
                "message_type": (
                    f"Messages of type {parent.message_type} are not replyable from the inbox."
                )
            }
        )
    if not isinstance(payload, dict):
        raise ValidationError({"payload": "Reply payload must be a JSON object."})
    if idempotency_key:
        existing = AgentMessage.objects.filter(
            engagement=parent.engagement,
            message_type=message_type
            or REPLY_MESSAGE_TYPE_BY_PARENT.get(parent.message_type, ""),
            correlation_id=str(idempotency_key)[:64],
        ).order_by("created_at").first()
        if existing is not None:
            return existing

    if parent.message_type == AgentMessage.MessageType.APPROVAL_REQUEST:
        approval_id = payload.get("approval_id")
        if approval_id is None:
            parent_payload = parent.payload if isinstance(parent.payload, dict) else {}
            approval_id = parent_payload.get("approval_id")
        if not approval_id:
            raise ValidationError(
                {"payload": "An approval_id is required to reply to an approval request."}
            )
        decision = str(payload.get("decision") or "").upper()
        if decision not in ("APPROVED", "DENIED"):
            raise ValidationError(
                {"payload": "decision must be APPROVED or DENIED."}
            )
        reply_payload = {
            "approval_id": str(approval_id),
            "decision": decision,
            "rationale": str(payload.get("rationale") or rationale or "").strip(),
        }
        validate_agent_message(
            message_type=AgentMessage.MessageType.APPROVAL_RESULT,
            schema_version=1,
            payload=reply_payload,
        )
        from apps.approvals import services as approval_services
        from apps.approvals.models import ApprovalRequest

        approval = ApprovalRequest.objects.filter(
            pk=approval_id, engagement=parent.engagement
        ).first()
        if approval is None:
            raise ValidationError(
                {"payload": "Approval request was not found in this engagement."}
            )
        if approval.status != ApprovalRequest.Status.PENDING:
            raise ValidationError(
                {"payload": f"Approval request is already {approval.status}."}
            )
        approval_services.decide_approval_request(
            approval_request=approval,
            actor=actor,
            decision=decision,
            rationale=reply_payload["rationale"],
        )
        result = (
            AgentMessage.objects.filter(
                engagement=parent.engagement,
                message_type=AgentMessage.MessageType.APPROVAL_RESULT,
                payload__approval_id=str(approval.id),
            )
            .order_by("-created_at", "-id")
            .first()
        )
        if result is None:
            raise ValidationError(
                {"detail": "Approval decision recorded but result message was unavailable."}
            )
        thread_id = parent.thread_id or str(parent.id)
        update_fields = []
        if result.parent_message_id != parent.id:
            result.parent_message = parent
            update_fields.append("parent_message")
        if not result.thread_id:
            result.thread_id = thread_id
            update_fields.append("thread_id")
        if update_fields:
            result.save(update_fields=update_fields)
        mark_message_read(message=parent, user=actor, read=True)
        return result

    expected_type = REPLY_MESSAGE_TYPE_BY_PARENT.get(parent.message_type)
    reply_type = message_type or expected_type
    if reply_type != expected_type:
        raise ValidationError(
            {
                "message_type": (
                    f"Replies to {parent.message_type} must use message_type {expected_type}."
                )
            }
        )
    if reply_type == AgentMessage.MessageType.DECISION:
        clean_payload = dict(payload)
        if rationale and not clean_payload.get("rationale"):
            clean_payload["rationale"] = rationale
        if not str(clean_payload.get("decision") or "").strip():
            raise ValidationError(
                {"payload": "A structured decision is required for this reply."}
            )
        if not str(clean_payload.get("rationale") or "").strip():
            raise ValidationError(
                {"payload": "A rationale is required for this reply."}
            )
        validate_agent_message(
            message_type=reply_type, schema_version=1, payload=clean_payload
        )
    else:
        clean_payload = dict(payload)
        validate_agent_message(
            message_type=reply_type, schema_version=1, payload=clean_payload
        )

    if parent.sender_type == AgentMessage.SenderType.AGENT:
        recipient_type = AgentMessage.RecipientType.AGENT
        recipient = parent.sender_name or (
            parent.agent_run.agent_id if parent.agent_run_id else ""
        )
    else:
        recipient_type = AgentMessage.RecipientType.BROADCAST
        recipient = ""
    thread_id = parent.thread_id or str(parent.id)
    sender_name = actor.get_username() if hasattr(actor, "get_username") else str(actor)
    reply = record_agent_message(
        engagement=parent.engagement,
        message_type=reply_type,
        payload=clean_payload,
        schema_version=1,
        task=parent.task,
        finding_id=parent.finding_id,
        sender_type=AgentMessage.SenderType.HUMAN,
        sender_actor=actor,
        sender_name=sender_name,
        recipient_type=recipient_type,
        recipient=recipient,
        thread_id=thread_id,
        parent_message=parent,
        correlation_id=str(idempotency_key)[:64] if idempotency_key else None,
        dedupe=bool(idempotency_key),
    )
    mark_message_read(message=parent, user=actor, read=True)
    return reply
