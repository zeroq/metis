"""Task lifecycle services with explicit state transitions and auditability."""

import uuid

from apps.engagements.audit import record_audit_event
from apps.engagements.models import EngagementAuditEvent
from apps.events.sanitize import sanitize_data, sanitize_text
from apps.events.services import record_event
from django.db import IntegrityError, transaction
from rest_framework.exceptions import ValidationError

from .models import Task

ALLOWED_TRANSITIONS: dict[str, frozenset[str]] = {
    Task.Status.QUEUED: frozenset(
        {
            Task.Status.CLAIMED,
            Task.Status.WAITING_FOR_APPROVAL,
            Task.Status.PAUSED,
            Task.Status.CANCELLED,
        }
    ),
    Task.Status.CLAIMED: frozenset(
        {
            Task.Status.RUNNING,
            Task.Status.QUEUED,
            Task.Status.PAUSED,
            Task.Status.FAILED,
            Task.Status.CANCELLED,
        }
    ),
    Task.Status.RUNNING: frozenset(
        {
            Task.Status.QUEUED,
            Task.Status.WAITING_FOR_INPUT,
            Task.Status.WAITING_FOR_APPROVAL,
            Task.Status.PAUSED,
            Task.Status.COMPLETED,
            Task.Status.FAILED,
            Task.Status.CANCELLED,
        }
    ),
    Task.Status.WAITING_FOR_INPUT: frozenset(
        {
            Task.Status.RUNNING,
            Task.Status.PAUSED,
            Task.Status.FAILED,
            Task.Status.CANCELLED,
        }
    ),
    Task.Status.WAITING_FOR_APPROVAL: frozenset(
        {
            Task.Status.RUNNING,
            Task.Status.QUEUED,
            Task.Status.PAUSED,
            Task.Status.FAILED,
            Task.Status.CANCELLED,
        }
    ),
    Task.Status.PAUSED: frozenset(
        {Task.Status.QUEUED, Task.Status.CANCELLED, Task.Status.FAILED}
    ),
    Task.Status.COMPLETED: frozenset(),
    Task.Status.FAILED: frozenset(),
    Task.Status.CANCELLED: frozenset(),
}


def task_snapshot(task: Task) -> dict:
    return {
        "id": str(task.id),
        "title": task.title,
        "description": task.description,
        "status": task.status,
        "priority": task.priority,
        "owner": task.owner.get_username() if task.owner_id else None,
        "assigned_agent": task.assigned_agent,
        "provider": task.provider,
        "model": task.model,
        "scope": task.scope,
        "timeout_seconds": task.timeout_seconds,
        "max_retries": task.max_retries,
        "attempt_count": task.attempt_count,
        "claimed_by": task.claimed_by,
        "depends_on": sorted(str(dep_id) for dep_id in task.depends_on.values_list("id", flat=True)),
        "created_by": task.created_by.get_username() if task.created_by_id else None,
    }


def _validate_dependencies(task: Task, dependencies: list[Task]) -> None:
    for dependency in dependencies:
        if dependency.engagement_id != task.engagement_id:
            raise ValidationError(
                {"depends_on": "Dependencies must belong to the same engagement."}
            )
        if dependency.id == task.id:
            raise ValidationError({"depends_on": "A task cannot depend on itself."})

    seen: set = set()
    stack = list(dependencies)
    while stack:
        current = stack.pop()
        if current.id == task.id:
            raise ValidationError(
                {"depends_on": "Dependency cycle detected."}
            )
        if current.id in seen:
            continue
        seen.add(current.id)
        stack.extend(list(current.depends_on.all()))


def create_task(*, engagement, actor, data: dict) -> Task:
    title = (data.get("title") or "").strip()
    if not title:
        raise ValidationError({"title": "Title is required."})

    idempotency_key = (data.get("idempotency_key") or "").strip()[:200] or None
    if idempotency_key:
        existing = Task.objects.filter(
            engagement=engagement, idempotency_key=idempotency_key
        ).first()
        if existing is not None:
            return existing

    metadata = data.get("metadata") or {}
    if not isinstance(metadata, dict):
        raise ValidationError({"metadata": "Must be a JSON object."})

    task = Task(
        id=uuid.uuid4(),
        engagement=engagement,
        title=title,
        description=data.get("description", "") or "",
        status=Task.Status.QUEUED,
        priority=data.get("priority", Task.Priority.MEDIUM),
        owner=data.get("owner"),
        assigned_agent=(data.get("assigned_agent") or "").strip(),
        provider=(data.get("provider") or "").strip(),
        model=(data.get("model") or "").strip(),
        scope=data.get("scope", "") or "",
        metadata=sanitize_data(metadata),
        idempotency_key=idempotency_key,
        timeout_seconds=data.get("timeout_seconds", 300),
        max_retries=data.get("max_retries", 2),
        created_by=actor if getattr(actor, "is_authenticated", False) else None,
    )
    if not 1 <= int(task.timeout_seconds) <= 3600:
        raise ValidationError({"timeout_seconds": "Timeout must be between 1 and 3600 seconds."})
    if not 0 <= int(task.max_retries) <= 10:
        raise ValidationError({"max_retries": "Max retries must be between 0 and 10."})
    dependencies = list(data.get("depends_on") or [])
    _validate_dependencies(task, dependencies)

    correlation_id = str(uuid.uuid4())
    with transaction.atomic():
        try:
            with transaction.atomic():
                task.save()
        except IntegrityError:
            if idempotency_key:
                existing = Task.objects.filter(
                    engagement=engagement, idempotency_key=idempotency_key
                ).first()
                if existing is not None:
                    return existing
            raise
        if dependencies:
            task.depends_on.set(dependencies)
        snapshot = task_snapshot(task)
        summary = f"Created task '{task.title}'."
        record_audit_event(
            engagement=engagement,
            actor=actor,
            action=EngagementAuditEvent.Action.TASK_CREATED,
            target_type="task",
            target_id=str(task.id),
            summary=summary,
            details={"task": snapshot},
            correlation_id=correlation_id,
        )
        record_event(
            engagement=engagement,
            event_type="task.created",
            actor=actor,
            payload={
                "task_id": str(task.id),
                "task": snapshot,
                "summary": summary,
            },
            correlation_id=correlation_id,
            task_id=task.id,
        )
    return task


RERUNNABLE_STATUSES = frozenset(
    {
        Task.Status.FAILED,
        Task.Status.CANCELLED,
        Task.Status.COMPLETED,
    }
)
ACTIVE_AGENT_RUN_STATUSES = (
    "CLAIMED",
    "RUNNING",
    "WAITING_FOR_INPUT",
    "WAITING_FOR_APPROVAL",
)


def rerun_task(*, task: Task, actor, rationale: str = "") -> Task:
    """Reset a terminal task to QUEUED for a fresh operator-requested attempt.

    Failed, cancelled, and completed tasks may be re-run. Attempt numbering is
    preserved so new AgentRun rows do not collide with prior attempt history
    and the full provenance chain remains auditable.
    """
    rationale_text = sanitize_text((rationale or "").strip(), max_length=2000)

    with transaction.atomic():
        locked = (
            Task.objects.select_for_update()
            .select_related("engagement")
            .get(pk=task.pk)
        )
        if locked.status not in RERUNNABLE_STATUSES:
            raise ValidationError(
                {
                    "status": (
                        f"Task is {locked.status}; only failed, cancelled, or "
                        "completed tasks can be re-run."
                    )
                }
            )
        if locked.agent_runs.filter(status__in=ACTIVE_AGENT_RUN_STATUSES).exists():
            raise ValidationError({"task": "Task already has an active agent run."})

        before = task_snapshot(locked)
        previous_status = locked.status
        locked.status = Task.Status.QUEUED
        locked.claimed_by = ""
        locked.claimed_at = None
        locked.lease_expires_at = None
        locked.last_heartbeat_at = None
        locked.save(
            update_fields=[
                "status",
                "claimed_by",
                "claimed_at",
                "lease_expires_at",
                "last_heartbeat_at",
                "updated_at",
            ]
        )
        after = task_snapshot(locked)
        summary = (
            f"Re-ran task '{locked.title}' from {previous_status}; "
            "queued for a new attempt."
        )
        correlation_id = str(uuid.uuid4())
        record_audit_event(
            engagement=locked.engagement,
            actor=actor,
            action=EngagementAuditEvent.Action.TASK_RETRY_SCHEDULED,
            target_type="task",
            target_id=str(locked.id),
            summary=summary,
            details={
                "before": before,
                "after": after,
                "changed_fields": [
                    "status",
                    "claimed_by",
                    "claimed_at",
                    "lease_expires_at",
                    "last_heartbeat_at",
                ],
                "previous_status": previous_status,
                "next_attempt": locked.attempt_count + 1,
                "source": "operator_rerun",
            },
            rationale=rationale_text or "Operator requested a task re-run.",
            correlation_id=correlation_id,
        )
        record_event(
            engagement=locked.engagement,
            event_type="task.rerun_requested",
            actor=actor,
            payload={
                "task_id": str(locked.id),
                "task": after,
                "before": before,
                "after": after,
                "previous_status": previous_status,
                "next_attempt": locked.attempt_count + 1,
                "source": "operator_rerun",
                "summary": summary,
            },
            correlation_id=correlation_id,
            task_id=locked.id,
        )
    return locked


def update_task(*, task: Task, actor, changes: dict, rationale: str = "") -> Task:
    updates = dict(changes)
    rationale_text = (rationale or "").strip()

    if "title" in updates:
        title = (updates["title"] or "").strip()
        if not title:
            raise ValidationError({"title": "Title cannot be blank."})
        updates["title"] = title
    if "assigned_agent" in updates:
        updates["assigned_agent"] = (updates["assigned_agent"] or "").strip()
    if "provider" in updates:
        updates["provider"] = (updates["provider"] or "").strip()
    if "model" in updates:
        updates["model"] = (updates["model"] or "").strip()
    if "timeout_seconds" in updates and not 1 <= int(updates["timeout_seconds"]) <= 3600:
        raise ValidationError({"timeout_seconds": "Timeout must be between 1 and 3600 seconds."})
    if "max_retries" in updates and not 0 <= int(updates["max_retries"]) <= 10:
        raise ValidationError({"max_retries": "Max retries must be between 0 and 10."})
    if "metadata" in updates:
        if not isinstance(updates["metadata"], dict):
            raise ValidationError({"metadata": "Must be a JSON object."})
        updates["metadata"] = sanitize_data(updates["metadata"])

    new_status = updates.get("status", task.status)
    if new_status != task.status and new_status not in ALLOWED_TRANSITIONS.get(
        task.status, frozenset()
    ):
        raise ValidationError(
            {"status": f"Cannot transition task from {task.status} to {new_status}."}
        )

    dependencies = None
    if "depends_on" in updates:
        dependencies = list(updates.pop("depends_on") or [])
        _validate_dependencies(task, dependencies)

    before = task_snapshot(task)
    simple_fields = (
        "title",
        "description",
        "priority",
        "owner",
        "assigned_agent",
        "provider",
        "model",
        "scope",
        "metadata",
        "timeout_seconds",
        "max_retries",
        "status",
    )
    changed_fields = []
    for field in simple_fields:
        if field in updates and getattr(task, field) != updates[field]:
            changed_fields.append(field)
            setattr(task, field, updates[field])

    dependencies_changed = False
    if dependencies is not None:
        current_ids = set(task.depends_on.values_list("id", flat=True))
        new_ids = {dependency.id for dependency in dependencies}
        dependencies_changed = current_ids != new_ids

    if not changed_fields and not dependencies_changed:
        return task

    status_changed = "status" in changed_fields
    correlation_id = str(uuid.uuid4())
    with transaction.atomic():
        task.save()
        if dependencies_changed:
            task.depends_on.set(dependencies or [])
        after = task_snapshot(task)
        if status_changed:
            summary = (
                f"Changed task '{task.title}' status from {before['status']} "
                f"to {after['status']}."
            )
            action = EngagementAuditEvent.Action.TASK_STATUS_CHANGED
            event_type = "task.status_changed"
        else:
            summary = f"Updated task '{task.title}'."
            action = EngagementAuditEvent.Action.TASK_UPDATED
            event_type = "task.updated"
        record_audit_event(
            engagement=task.engagement,
            actor=actor,
            action=action,
            target_type="task",
            target_id=str(task.id),
            summary=summary,
            details={
                "before": before,
                "after": after,
                "changed_fields": changed_fields,
            },
            rationale=rationale_text,
            correlation_id=correlation_id,
        )
        record_event(
            engagement=task.engagement,
            event_type=event_type,
            actor=actor,
            payload={
                "task_id": str(task.id),
                "task": after,
                "before": before,
                "after": after,
                "changed_fields": changed_fields,
                "summary": summary,
            },
            correlation_id=correlation_id,
            task_id=task.id,
        )
    return task
