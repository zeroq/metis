"""Operator emergency stop/resume and execution-status reporting (#53).

Stopping an engagement is operational state only: it never changes scope,
execution policy, or approval decisions. It prevents new task claims and tool
calls, pauses queued and active work at safe boundaries, and resumes paused
work explicitly after an operator clears the stop.
"""

from __future__ import annotations

import uuid
from datetime import timedelta
from typing import TYPE_CHECKING

from apps.events.sanitize import sanitize_text
from apps.events.services import record_event
from django.db import transaction
from django.utils import timezone

from .audit import record_audit_event
from .execution_policy import (
    DEFAULT_EXECUTION_POLICY,
    active_blackout_window,
)
from .models import EngagementAuditEvent

if TYPE_CHECKING:
    from .models import Engagement

_ACTIVE_RUN_STATUSES = (
    "CLAIMED",
    "RUNNING",
    "WAITING_FOR_INPUT",
    "WAITING_FOR_APPROVAL",
)
_PAUSABLE_TASK_STATUSES = (
    "QUEUED",
    "CLAIMED",
    "RUNNING",
    "WAITING_FOR_INPUT",
    "WAITING_FOR_APPROVAL",
)


def _username(user) -> str | None:
    if user is None or not getattr(user, "is_authenticated", False):
        return None
    return user.get_username()


def effective_execution_policy(engagement) -> dict:
    policy = engagement.execution_policy if isinstance(engagement.execution_policy, dict) else {}
    return {**DEFAULT_EXECUTION_POLICY, **policy}


def execution_status(engagement) -> dict:
    """Return limits, active throttling/blackout, stop state, and active work."""
    from apps.agents.models import AgentRun
    from apps.executions.models import ToolInvocation
    from apps.tasks.models import Task

    policy = effective_execution_policy(engagement)
    now = timezone.now()
    active_window = active_blackout_window(policy.get("blackout_windows") or [], now=now)
    recent_blocks = ToolInvocation.objects.filter(
        engagement=engagement,
        status=ToolInvocation.Status.BLOCKED,
        started_at__gte=now - timedelta(hours=1),
    ).order_by("-started_at")
    throttle_keywords = (
        "rate limit",
        "minimum interval",
        "concurrency limit",
        "blackout window",
        "execution is stopped",
    )
    throttle_blocks = []
    for invocation in recent_blocks[:200]:
        message = (invocation.error_message or "").lower()
        if any(keyword in message for keyword in throttle_keywords):
            throttle_blocks.append(invocation)
    last_block = throttle_blocks[0] if throttle_blocks else None
    throttling_enabled = any(
        int(policy.get(key) or 0) > 0
        for key in (
            "max_requests_per_second_per_target",
            "max_requests_per_minute_per_target",
            "min_target_interval_ms",
            "max_concurrent_tool_calls_per_target",
        )
    )
    stopped_by = engagement.execution_stopped_by if engagement.execution_stopped_by_id else None
    return {
        "engagement_id": str(engagement.id),
        "slug": engagement.slug,
        "status": engagement.status,
        "stopped": engagement.execution_stopped_at is not None,
        "stopped_at": (
            engagement.execution_stopped_at.isoformat()
            if engagement.execution_stopped_at
            else None
        ),
        "stopped_by": _username(stopped_by),
        "stop_reason": engagement.execution_stop_reason,
        "limits": {
            "allowed_kinds": list(policy.get("allowed_kinds") or []),
            "max_timeout_seconds": policy.get("max_timeout_seconds"),
            "max_output_bytes": policy.get("max_output_bytes"),
            "max_arguments": policy.get("max_arguments"),
            "max_targets": policy.get("max_targets"),
            "max_memory_mb": policy.get("max_memory_mb"),
            "max_cpus": policy.get("max_cpus"),
            "require_isolation": bool(policy.get("require_isolation")),
            "max_requests_per_second_per_target": int(
                policy.get("max_requests_per_second_per_target") or 0
            ),
            "max_requests_per_minute_per_target": int(
                policy.get("max_requests_per_minute_per_target") or 0
            ),
            "min_target_interval_ms": int(
                policy.get("min_target_interval_ms") or 0
            ),
            "max_concurrent_tool_calls_per_target": int(
                policy.get("max_concurrent_tool_calls_per_target") or 0
            ),
            "max_concurrent_agent_runs_per_target": int(
                policy.get("max_concurrent_agent_runs_per_target") or 0
            ),
            "blackout_windows": list(policy.get("blackout_windows") or []),
        },
        "throttling": {
            "enabled": throttling_enabled,
            "active": throttling_enabled and engagement.execution_stopped_at is None,
            "active_blackout_window": active_window,
            "recent_blocked_count": len(throttle_blocks),
            "last_blocked_at": (
                last_block.started_at.isoformat() if last_block is not None else None
            ),
            "last_blocked_reason": (
                last_block.error_message if last_block is not None else ""
            ),
        },
        "active": {
            "agent_runs": AgentRun.objects.filter(
                engagement=engagement, status__in=_ACTIVE_RUN_STATUSES
            ).count(),
            "paused_tasks": Task.objects.filter(
                engagement=engagement, status=Task.Status.PAUSED
            ).count(),
            "running_tool_invocations": ToolInvocation.objects.filter(
                engagement=engagement,
                status=ToolInvocation.Status.RUNNING,
                admitted_at__isnull=False,
                finished_at__isnull=True,
            ).count(),
        },
    }


def _transition_task_paused(
    *,
    task,
    before_status: str,
    actor,
    reason_text: str,
    correlation_id: str,
    now,
) -> None:
    record_audit_event(
        engagement=task.engagement,
        actor=actor,
        action=EngagementAuditEvent.Action.TASK_INTERRUPTED,
        target_type="task",
        target_id=str(task.id),
        summary=f"Paused task '{task.title}' because engagement execution stopped.",
        details={
            "task_id": str(task.id),
            "before": {"status": before_status},
            "after": {"status": task.status},
            "changed_fields": ["status"],
        },
        rationale=reason_text,
        correlation_id=correlation_id,
    )
    record_event(
        engagement=task.engagement,
        event_type="task.paused",
        actor=actor,
        payload={
            "task_id": str(task.id),
            "before": {"status": before_status},
            "after": {"status": task.status},
            "changed_fields": ["status"],
            "rationale": reason_text,
            "summary": f"Paused task '{task.title}' for engagement stop.",
        },
        correlation_id=correlation_id,
        task_id=task.id,
    )


def stop_engagement_execution(*, engagement, actor, reason: str = "") -> Engagement:
    """Emergency-stop claims/tool calls and pause active/queued work idempotently."""
    from apps.agents.models import AgentRun
    from apps.tasks.models import Task

    reason_text = sanitize_text((reason or "").strip(), max_length=2000) or (
        "Emergency stop requested by operator."
    )

    def apply():
        with transaction.atomic():
            locked = (
                type(engagement).objects.select_for_update()
                .select_related("execution_stopped_by")
                .get(pk=engagement.pk)
            )
            if locked.execution_stopped_at is not None:
                return locked, False, 0, 0
            now = timezone.now()
            locked.execution_stopped_at = now
            locked.execution_stop_reason = reason_text
            locked.execution_stopped_by = (
                actor if getattr(actor, "is_authenticated", False) else None
            )
            locked.save(
                update_fields=[
                    "execution_stopped_at",
                    "execution_stop_reason",
                    "execution_stopped_by",
                    "updated_at",
                ]
            )
            correlation_id = str(uuid.uuid4())
            tasks = list(
                Task.objects.select_for_update()
                .filter(
                    engagement=locked,
                    status__in=_PAUSABLE_TASK_STATUSES,
                )
                .order_by("created_at", "id")
            )
            paused_tasks = 0
            interrupted_runs = 0
            for task in tasks:
                before = task.status
                task.status = Task.Status.PAUSED
                task.claimed_by = ""
                task.claimed_at = None
                task.lease_expires_at = None
                task.save(
                    update_fields=[
                        "status",
                        "claimed_by",
                        "claimed_at",
                        "lease_expires_at",
                        "attempt_count",
                        "updated_at",
                    ]
                )
                paused_tasks += 1
                _transition_task_paused(
                    task=task,
                    before_status=before,
                    actor=actor,
                    reason_text=reason_text,
                    correlation_id=correlation_id,
                    now=now,
                )
                active_runs = list(
                    AgentRun.objects.select_for_update().filter(
                        task=task,
                        status__in=_ACTIVE_RUN_STATUSES,
                    )
                )
                for run in active_runs:
                    run.status = AgentRun.Status.INTERRUPTED
                    run.finished_at = now
                    run.error_message = f"Paused: {reason_text}"
                    metadata = dict(run.metadata or {})
                    metadata.pop("pending_approval", None)
                    run.metadata = metadata
                    run.save(
                        update_fields=[
                            "status",
                            "finished_at",
                            "error_message",
                            "metadata",
                            "updated_at",
                        ]
                    )
                    interrupted_runs += 1
                    record_audit_event(
                        engagement=locked,
                        actor=actor,
                        action=EngagementAuditEvent.Action.AGENT_RUN_INTERRUPTED,
                        target_type="agent_run",
                        target_id=str(run.id),
                        summary=(
                            f"Interrupted agent run {run.id} for engagement stop."
                        ),
                        details={
                            "run_id": str(run.id),
                            "task_id": str(task.id),
                            "status": run.status,
                        },
                        rationale=reason_text,
                        correlation_id=correlation_id,
                    )
                    record_event(
                        engagement=locked,
                        event_type="agent_run.interrupted",
                        actor=actor,
                        payload={
                            "run_id": str(run.id),
                            "task_id": str(task.id),
                            "status": run.status,
                            "error": run.error_message,
                            "summary": f"Paused agent run for task '{task.title}'.",
                        },
                        correlation_id=correlation_id,
                        task_id=task.id,
                        agent_run_id=run.id,
                    )
            # Queued tasks that had no attempt still count as paused tasks.
            summary = (
                f"Stopped execution for engagement '{locked.slug}' "
                f"({paused_tasks} task(s), {interrupted_runs} active run(s))."
            )
            details = {
                "stopped_at": now.isoformat(),
                "reason": reason_text,
                "paused_tasks": paused_tasks,
                "interrupted_runs": interrupted_runs,
            }
            record_audit_event(
                engagement=locked,
                actor=actor,
                action=EngagementAuditEvent.Action.ENGAGEMENT_EXECUTION_STOPPED,
                target_type="engagement",
                target_id=str(locked.id),
                summary=summary,
                details=details,
                rationale=reason_text,
                correlation_id=correlation_id,
            )
            record_event(
                engagement=locked,
                event_type="engagement.execution_stopped",
                actor=actor,
                payload={**details, "summary": summary},
                correlation_id=correlation_id,
            )
            return locked, True, paused_tasks, interrupted_runs

    locked, changed, _, _ = apply()
    if changed and locked is not engagement:
        engagement.refresh_from_db()
    return locked


def resume_engagement_execution(*, engagement, actor, rationale: str = "") -> Engagement:
    """Clear an operator stop and requeue paused tasks without re-running work."""
    from apps.tasks.models import Task

    rationale_text = sanitize_text((rationale or "").strip(), max_length=2000) or (
        "Controlled resume requested by operator."
    )

    def apply():
        with transaction.atomic():
            locked = (
                type(engagement).objects.select_for_update()
                .select_related("execution_stopped_by")
                .get(pk=engagement.pk)
            )
            if locked.execution_stopped_at is None:
                return locked, False
            now = timezone.now()
            prior_reason = locked.execution_stop_reason
            locked.execution_stopped_at = None
            locked.execution_stop_reason = ""
            locked.execution_stopped_by = None
            locked.save(
                update_fields=[
                    "execution_stopped_at",
                    "execution_stop_reason",
                    "execution_stopped_by",
                    "updated_at",
                ]
            )
            correlation_id = str(uuid.uuid4())
            paused_tasks = list(
                Task.objects.select_for_update()
                .filter(engagement=locked, status=Task.Status.PAUSED)
                .order_by("created_at", "id")
            )
            for task in paused_tasks:
                before = task.status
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
                record_audit_event(
                    engagement=locked,
                    actor=actor,
                    action=EngagementAuditEvent.Action.TASK_STATUS_CHANGED,
                    target_type="task",
                    target_id=str(task.id),
                    summary=f"Requeued paused task '{task.title}' after controlled resume.",
                    details={
                        "task_id": str(task.id),
                        "before": {"status": before},
                        "after": {"status": task.status},
                        "changed_fields": ["status"],
                    },
                    rationale=rationale_text,
                    correlation_id=correlation_id,
                )
                record_event(
                    engagement=locked,
                    event_type="task.requeued",
                    actor=actor,
                    payload={
                        "task_id": str(task.id),
                        "before": {"status": before},
                        "after": {"status": task.status},
                        "changed_fields": ["status"],
                        "rationale": rationale_text,
                        "summary": f"Requeued paused task '{task.title}' after resume.",
                    },
                    correlation_id=correlation_id,
                    task_id=task.id,
                )
            summary = (
                f"Resumed execution for engagement '{locked.slug}' "
                f"({len(paused_tasks)} paused task(s) requeued)."
            )
            details = {
                "resumed_at": now.isoformat(),
                "previous_stop_reason": prior_reason,
                "requeued_tasks": len(paused_tasks),
            }
            record_audit_event(
                engagement=locked,
                actor=actor,
                action=EngagementAuditEvent.Action.ENGAGEMENT_EXECUTION_RESUMED,
                target_type="engagement",
                target_id=str(locked.id),
                summary=summary,
                details=details,
                rationale=rationale_text,
                correlation_id=correlation_id,
            )
            record_event(
                engagement=locked,
                event_type="engagement.execution_resumed",
                actor=actor,
                payload={**details, "summary": summary},
                correlation_id=correlation_id,
            )
            return locked, True

    locked, _ = apply()
    return locked
