"""Dependency-aware engagement planning orchestration (#30).

A plan decomposes an operator or agent supplied engagement objective into
specialist tasks with explicit dependencies and optional human approval
checkpoints. Materialization is transactional and idempotent per plan/step key,
and approval gates pause only the gated step branch.
"""

from __future__ import annotations

import re

from apps.approvals import services as approval_services
from apps.engagements.audit import record_audit_event
from apps.engagements.models import EngagementAuditEvent
from apps.events.sanitize import sanitize_data, sanitize_text
from apps.events.services import record_event
from apps.tasks import services as task_services
from apps.tasks.models import Task
from django.db import transaction
from django.utils import timezone
from rest_framework.exceptions import ValidationError

from .models import EngagementPlan, OrchestrationDecision, PlanStep
from .routing import ROLE_TO_AGENT

_KEY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,79}$")
MAX_PLAN_STEPS = 50


def _resolve_agent(value: str) -> str:
    token = (value or "").strip()
    if token.lower() in ROLE_TO_AGENT:
        return ROLE_TO_AGENT[token.lower()]
    return token[:120]


def _validate_steps(steps) -> list[dict]:
    if not isinstance(steps, list) or not steps:
        raise ValidationError({"steps": "At least one plan step is required."})
    if len(steps) > MAX_PLAN_STEPS:
        raise ValidationError(
            {"steps": f"A plan may contain at most {MAX_PLAN_STEPS} steps."}
        )
    normalized = []
    seen_keys: set[str] = set()
    for index, raw in enumerate(steps):
        if not isinstance(raw, dict):
            raise ValidationError({"steps": f"Step {index} must be an object."})
        key = str(raw.get("key") or "").strip()
        if not key or not _KEY_RE.match(key):
            raise ValidationError(
                {
                    "steps": (
                        f"Step {index} requires a key matching letters, digits, "
                        "underscore, or hyphen (max 80 characters)."
                    )
                }
            )
        if key in seen_keys:
            raise ValidationError({"steps": f"Duplicate plan step key '{key}'."})
        seen_keys.add(key)
        title = str(raw.get("title") or "").strip()
        if not title:
            raise ValidationError({"steps": f"Step '{key}' requires a title."})
        assigned = _resolve_agent(raw.get("assigned_agent") or raw.get("agent"))
        if not assigned:
            raise ValidationError(
                {"steps": f"Step '{key}' requires an assigned_agent."}
            )
        depends = raw.get("depends_on") or raw.get("depends_on_keys") or []
        if not isinstance(depends, list) or any(
            not isinstance(item, str) or not item.strip() for item in depends
        ):
            raise ValidationError(
                {"steps": f"Step '{key}' depends_on must be a list of step keys."}
            )
        depends = list(dict.fromkeys(item.strip() for item in depends))
        if key in depends:
            raise ValidationError(
                {"steps": f"Step '{key}' cannot depend on itself."}
            )
        priority = str(raw.get("priority") or Task.Priority.MEDIUM).upper()
        if priority not in Task.Priority.values:
            priority = Task.Priority.MEDIUM
        requires_approval = bool(raw.get("requires_approval"))
        normalized.append(
            {
                "key": key,
                "title": title[:200],
                "description": str(raw.get("description") or ""),
                "assigned_agent": assigned,
                "depends_on": depends,
                "priority": priority,
                "scope": str(raw.get("scope") or ""),
                "requires_approval": requires_approval,
                "approval_reason": str(
                    raw.get("approval_reason") or ""
                ).strip()[:2000],
                "metadata": sanitize_data(
                    raw.get("metadata")
                    if isinstance(raw.get("metadata"), dict)
                    else {}
                ),
                "position": index,
            }
        )
    keys = {step["key"] for step in normalized}
    for step in normalized:
        for dependency in step["depends_on"]:
            if dependency not in keys:
                raise ValidationError(
                    {
                        "steps": (
                            f"Step '{step['key']}' depends on unknown step "
                            f"'{dependency}'."
                        )
                    }
                )
    # Cycle check + stable topological order.
    by_key = {step["key"]: step for step in normalized}
    visiting: set[str] = set()
    visited: set[str] = set()
    ordered: list[dict] = []

    def visit(key: str):
        if key in visited:
            return
        if key in visiting:
            raise ValidationError({"steps": "Plan step dependencies contain a cycle."})
        visiting.add(key)
        for dependency in by_key[key]["depends_on"]:
            visit(dependency)
        visiting.remove(key)
        visited.add(key)
        ordered.append(by_key[key])

    for step in normalized:
        visit(step["key"])
    return ordered


def create_plan(
    *,
    engagement,
    actor,
    objective: str,
    steps: list,
    idempotency_key: str | None = None,
    metadata: dict | None = None,
) -> tuple[EngagementPlan, bool]:
    """Create a plan and materialize dependency-aware tasks idempotently."""
    objective_text = str(objective or "").strip()
    if not objective_text:
        raise ValidationError({"objective": "A plan objective is required."})
    if len(objective_text) > 4000:
        raise ValidationError({"objective": "Objective must be at most 4000 chars."})
    key = (idempotency_key or "").strip()[:200] or None
    if key:
        existing = EngagementPlan.objects.filter(idempotency_key=key).first()
        if existing is not None:
            return existing, False
    ordered = _validate_steps(steps)
    correlation_base = f"plan:{engagement.id}:{key or objective_text[:80]}"
    with transaction.atomic():
        plan = EngagementPlan.objects.create(
            engagement=engagement,
            objective=objective_text,
            idempotency_key=key,
            created_by=actor if getattr(actor, "is_authenticated", False) else None,
            metadata=sanitize_data(metadata or {}),
        )
        created_steps: dict[str, PlanStep] = {}
        task_by_key: dict[str, Task] = {}
        for spec in ordered:
            step = PlanStep.objects.create(
                plan=plan,
                key=spec["key"],
                title=spec["title"],
                description=spec["description"],
                assigned_agent=spec["assigned_agent"],
                depends_on_keys=spec["depends_on"],
                requires_approval=spec["requires_approval"],
                approval_reason=spec["approval_reason"],
                status=(
                    PlanStep.Status.WAITING_FOR_APPROVAL
                    if spec["requires_approval"]
                    else PlanStep.Status.QUEUED
                ),
                metadata=spec["metadata"],
                position=spec["position"],
            )
            dependencies = [
                task_by_key[dependency]
                for dependency in spec["depends_on"]
                if dependency in task_by_key
            ]
            task_metadata = {
                **(spec["metadata"] or {}),
                "source": "engagement_plan",
                "plan_id": str(plan.id),
                "plan_step_key": spec["key"],
                "plan_step_id": str(step.id),
                "depends_on_step_keys": spec["depends_on"],
                "requires_approval": spec["requires_approval"],
            }
            task = task_services.create_task(
                engagement=engagement,
                actor=actor,
                data={
                    "title": spec["title"],
                    "description": spec["description"],
                    "priority": spec["priority"],
                    "assigned_agent": spec["assigned_agent"],
                    "scope": spec["scope"],
                    "metadata": task_metadata,
                    "idempotency_key": f"plan-step:{plan.id}:{spec['key']}"[:200],
                    "depends_on": dependencies,
                },
            )
            approval = None
            if spec["requires_approval"]:
                task = task_services.update_task(
                    task=task,
                    actor=actor,
                    changes={"status": Task.Status.WAITING_FOR_APPROVAL},
                    rationale=(
                        f"Plan step '{spec['key']}' requires human approval before "
                        "scheduled execution."
                    ),
                )
                approval = approval_services.request_human_attention(
                    engagement=engagement,
                    actor=None,
                    task=None,
                    agent_run=None,
                    reason=(
                        spec["approval_reason"]
                        or f"Plan step '{spec['title']}' requires human approval."
                    ),
                    rationale=(
                        f"Plan '{plan.id}' step '{spec['key']}' ({spec['assigned_agent']}) "
                        "is an explicit human approval checkpoint."
                    ),
                    proposed_action={
                        "plan_id": str(plan.id),
                        "step_id": str(step.id),
                        "step_key": spec["key"],
                        "task_id": str(task.id),
                        "assigned_agent": spec["assigned_agent"],
                    },
                    provenance={
                        "source": "plan_step",
                        "plan_id": str(plan.id),
                        "step_id": str(step.id),
                        "step_key": spec["key"],
                        "task_id": str(task.id),
                        "engagement_id": str(engagement.id),
                    },
                )
                step.metadata = {
                    **(step.metadata or {}),
                    "approval_request_id": str(approval.id),
                }
                step.task = task
                step.save(update_fields=["metadata", "task", "updated_at"])
            else:
                step.task = task
                step.save(update_fields=["task", "updated_at"])
            task_by_key[spec["key"]] = task
            created_steps[spec["key"]] = step
            OrchestrationDecision.objects.get_or_create(
                idempotency_key=f"plan-step:{plan.id}:{spec['key']}"[:200],
                defaults={
                    "engagement": engagement,
                    "action": OrchestrationDecision.Action.PLAN_STEP_ENQUEUED,
                    "rationale": (
                        f"Materialized plan step '{spec['key']}' for "
                        f"{spec['assigned_agent']}"
                        + (
                            f" behind approval {approval.id}."
                            if approval is not None
                            else "."
                        )
                    ),
                    "details": sanitize_data(
                        {
                            "plan_id": str(plan.id),
                            "step_id": str(step.id),
                            "step_key": spec["key"],
                            "task_id": str(task.id),
                            "assigned_agent": spec["assigned_agent"],
                            "depends_on_step_keys": spec["depends_on"],
                            "depends_on_task_ids": [
                                str(dependency.id) for dependency in dependencies
                            ],
                            "requires_approval": spec["requires_approval"],
                            "approval_request_id": (
                                str(approval.id) if approval else None
                            ),
                        }
                    ),
                    "task": task,
                },
            )
            record_event(
                engagement=engagement,
                event_type="plan.step_enqueued",
                actor=actor,
                payload={
                    "plan_id": str(plan.id),
                    "step_id": str(step.id),
                    "step_key": spec["key"],
                    "task_id": str(task.id),
                    "assigned_agent": spec["assigned_agent"],
                    "requires_approval": spec["requires_approval"],
                    "approval_request_id": str(approval.id) if approval else None,
                    "summary": f"Enqueued plan step '{spec['title']}'.",
                },
                correlation_id=correlation_base[:64],
                task_id=task.id,
            )
        OrchestrationDecision.objects.get_or_create(
            idempotency_key=f"plan-created:{plan.id}"[:200],
            defaults={
                "engagement": engagement,
                "action": OrchestrationDecision.Action.PLAN_CREATED,
                "rationale": (
                    f"Created engagement plan with {len(ordered)} dependency-aware "
                    f"step(s) for objective: {objective_text[:300]}"
                ),
                "details": sanitize_data(
                    {
                        "plan_id": str(plan.id),
                        "objective": objective_text[:1000],
                        "step_keys": [spec["key"] for spec in ordered],
                        "approval_step_keys": [
                            spec["key"]
                            for spec in ordered
                            if spec["requires_approval"]
                        ],
                    }
                ),
            },
        )
        record_event(
            engagement=engagement,
            event_type="plan.created",
            actor=actor,
            payload={
                "plan_id": str(plan.id),
                "objective": objective_text[:1000],
                "step_count": len(ordered),
                "step_keys": [spec["key"] for spec in ordered],
                "summary": f"Created engagement plan: {objective_text[:200]}",
            },
            correlation_id=correlation_base[:64],
        )
        record_audit_event(
            engagement=engagement,
            actor=actor,
            action=EngagementAuditEvent.Action.PLAN_CREATED,
            target_type="engagement_plan",
            target_id=str(plan.id),
            summary=f"Created engagement plan with {len(ordered)} step(s).",
            details={
                "plan_id": str(plan.id),
                "objective": objective_text[:1000],
                "step_keys": [spec["key"] for spec in ordered],
            },
        )
    return plan, True


def resolve_plan_step_approval(*, approval, actor) -> None:
    """Apply an approval decision to its gated plan step (single branch)."""
    provenance = approval.provenance if isinstance(approval.provenance, dict) else {}
    if provenance.get("source") != "plan_step":
        return
    step_id = provenance.get("step_id")
    plan_id = provenance.get("plan_id")
    if not step_id or not plan_id:
        return
    with transaction.atomic():
        step = (
            PlanStep.objects.select_for_update()
            .select_related("plan", "task")
            .filter(pk=step_id, plan_id=plan_id, plan__engagement=approval.engagement)
            .first()
        )
        if step is None or step.status != PlanStep.Status.WAITING_FOR_APPROVAL:
            return
        task = step.task
        approved = approval.status == approval.Status.APPROVED
        metadata = dict(step.metadata or {})
        metadata["approval_decision"] = approval.status
        metadata["approval_decided_at"] = (
            approval.decided_at.isoformat() if approval.decided_at else None
        )
        if approved:
            if task is not None and task.status == Task.Status.WAITING_FOR_APPROVAL:
                task = task_services.update_task(
                    task=task,
                    actor=actor,
                    changes={"status": Task.Status.QUEUED},
                    rationale=f"Human approved plan checkpoint {approval.id}.",
                )
            step.status = PlanStep.Status.QUEUED
            summary = f"Approved plan step '{step.key}'; task queued."
            next_event = "plan.step_approved"
        else:
            if task is not None and task.status == Task.Status.WAITING_FOR_APPROVAL:
                task = task_services.update_task(
                    task=task,
                    actor=actor,
                    changes={"status": Task.Status.CANCELLED},
                    rationale=f"Plan checkpoint {approval.id} was {approval.status.lower()}.",
                )
            step.status = PlanStep.Status.CANCELLED
            summary = f"Plan step '{step.key}' not approved ({approval.status}); task cancelled."
            next_event = "plan.step_cancelled"
        step.metadata = metadata
        step.save(update_fields=["status", "metadata", "updated_at"])
        OrchestrationDecision.objects.get_or_create(
            idempotency_key=f"plan-step-approval:{approval.id}"[:200],
            defaults={
                "engagement": approval.engagement,
                "action": OrchestrationDecision.Action.APPROVAL_GATE_RESOLVED,
                "rationale": summary,
                "details": sanitize_data(
                    {
                        "approval_id": str(approval.id),
                        "gate_type": "PLAN_STEP",
                        "plan_id": str(step.plan_id),
                        "step_id": str(step.id),
                        "step_key": step.key,
                        "decision": approval.status,
                        "task_id": str(step.task_id) if step.task_id else None,
                    }
                ),
                "task": step.task,
            },
        )
        record_event(
            engagement=approval.engagement,
            event_type=next_event,
            actor=actor,
            payload={
                "plan_id": str(step.plan_id),
                "step_id": str(step.id),
                "step_key": step.key,
                "approval_id": str(approval.id),
                "decision": approval.status,
                "task_id": str(step.task_id) if step.task_id else None,
                "summary": summary,
            },
            task_id=step.task_id,
        )


def sync_plans(*, engagement) -> dict:
    """Sync plan step/plan statuses from materialized task state."""
    updated = 0
    completed = 0
    status_map = {
        Task.Status.QUEUED: PlanStep.Status.QUEUED,
        Task.Status.CLAIMED: PlanStep.Status.QUEUED,
        Task.Status.RUNNING: PlanStep.Status.QUEUED,
        Task.Status.WAITING_FOR_INPUT: PlanStep.Status.QUEUED,
        Task.Status.WAITING_FOR_APPROVAL: PlanStep.Status.WAITING_FOR_APPROVAL,
        Task.Status.COMPLETED: PlanStep.Status.COMPLETED,
        Task.Status.FAILED: PlanStep.Status.FAILED,
        Task.Status.CANCELLED: PlanStep.Status.CANCELLED,
    }
    plans = EngagementPlan.objects.filter(
        engagement=engagement, status=EngagementPlan.Status.ACTIVE
    ).prefetch_related("steps__task")
    for plan in plans:
        steps = list(plan.steps.all())
        for step in steps:
            if step.task is None:
                continue
            mapped = status_map.get(step.task.status)
            if mapped and mapped != step.status:
                step.status = mapped
                step.save(update_fields=["status", "updated_at"])
                updated += 1
        if steps and all(
            step.status
            in (PlanStep.Status.COMPLETED, PlanStep.Status.FAILED, PlanStep.Status.CANCELLED)
            for step in steps
        ):
            plan.status = (
                EngagementPlan.Status.COMPLETED
                if all(step.status == PlanStep.Status.COMPLETED for step in steps)
                else EngagementPlan.Status.CANCELLED
            )
            plan.save(update_fields=["status", "updated_at"])
            completed += 1
            record_event(
                engagement=engagement,
                event_type="plan.completed",
                payload={
                    "plan_id": str(plan.id),
                    "status": plan.status,
                    "summary": f"Plan {plan.id} reached terminal status {plan.status}.",
                },
            )
    return {"steps_updated": updated, "plans_completed": completed}
