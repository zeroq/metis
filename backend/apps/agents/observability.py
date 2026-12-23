"""Agent run observability, cost accounting, budgets, and run controls (#29).

Model providers and tools are never called here. Pricing is configuration
driven (``settings.METIS_PROVIDER_PRICING``) and all persisted costs are
estimates recorded alongside token usage so operators can audit spend.
"""

from __future__ import annotations

import time
from datetime import UTC, datetime
from decimal import Decimal, InvalidOperation

from apps.engagements.audit import record_audit_event
from apps.engagements.models import EngagementAuditEvent
from apps.events.sanitize import sanitize_data, sanitize_text
from apps.events.services import record_event
from apps.tasks.models import Task
from django.conf import settings
from django.db import OperationalError, transaction
from django.db.models import Sum
from django.utils import timezone
from rest_framework.exceptions import ValidationError

from .models import (
    AgentRun,
    BudgetAlert,
    EngagementBudget,
    OrchestrationDecision,
)

ZERO = Decimal("0")
COST_QUANTUM = Decimal("0.000001")
MAX_STREAM_TEXT_CHARS = 64_000

# Conservative published list-price defaults used only when the deployment has
# not configured explicit pricing. Providers should override via settings/env.
DEFAULT_MODEL_PRICING: dict[str, dict[str, str]] = {
    "gpt-4o-mini": {
        "input_per_million": "0.15",
        "output_per_million": "0.60",
    },
    "gpt-4o": {"input_per_million": "2.50", "output_per_million": "10.00"},
}


class BudgetExceededError(Exception):
    """Raised when a hard-stop engagement budget blocks further model calls."""


def _retry_locked(fn, *, max_retries: int = 8):
    for attempt in range(max_retries + 1):
        try:
            return fn()
        except OperationalError as exc:
            if "locked" not in str(exc).lower() or attempt >= max_retries:
                raise
            time.sleep(min(0.02 * (2**attempt), 0.4))


def _decimal(value) -> Decimal:
    if value is None or value == "":
        return ZERO
    try:
        return Decimal(str(value))
    except (InvalidOperation, ValueError, TypeError):
        return ZERO


def _quantize(value: Decimal) -> Decimal:
    return value.quantize(COST_QUANTUM)


# ----------------------------------------------------------------- pricing


def _price_entry(provider: str, model: str) -> dict | None:
    configured = getattr(settings, "METIS_PROVIDER_PRICING", None)
    if not isinstance(configured, dict):
        configured = {}
    provider_key = (provider or "").strip().lower()
    model_key = (model or "").strip().lower()
    candidates = [
        f"{provider_key}/{model_key}" if provider_key and model_key else "",
        model_key,
        provider_key,
        "default",
    ]
    for key in candidates:
        if not key:
            continue
        for lookup in (key, key.lower()):
            entry = configured.get(lookup)
            if isinstance(entry, dict):
                return entry
    for lookup in (model_key, provider_key):
        if lookup in DEFAULT_MODEL_PRICING:
            return DEFAULT_MODEL_PRICING[lookup]
    return None


def pricing_for(provider: str, model: str) -> dict:
    """Return normalized per-token rates for a provider/model pair."""
    entry = _price_entry(provider, model) or {}
    result = {"configured": bool(entry), "source": "configured" if entry else "unpriced"}
    if "input_per_million" in entry or "output_per_million" in entry:
        result["input_per_token"] = _decimal(entry.get("input_per_million")) / Decimal(
            1_000_000
        )
        result["output_per_token"] = _decimal(
            entry.get("output_per_million")
        ) / Decimal(1_000_000)
    elif "input_per_1k" in entry or "output_per_1k" in entry:
        result["input_per_token"] = _decimal(entry.get("input_per_1k")) / Decimal(1000)
        result["output_per_token"] = _decimal(entry.get("output_per_1k")) / Decimal(1000)
    else:
        result["input_per_token"] = ZERO
        result["output_per_token"] = ZERO
    return result


def estimate_cost(
    *, provider: str, model: str, prompt_tokens: int, completion_tokens: int
) -> Decimal:
    rates = pricing_for(provider, model)
    cost = (
        Decimal(int(prompt_tokens or 0)) * rates["input_per_token"]
        + Decimal(int(completion_tokens or 0)) * rates["output_per_token"]
    )
    return _quantize(cost)


def extract_token_counts(usage: dict | None) -> dict:
    usage = usage if isinstance(usage, dict) else {}
    prompt = int(usage.get("prompt_tokens") or 0)
    completion = int(usage.get("completion_tokens") or 0)
    total = int(usage.get("total_tokens") or prompt + completion)
    return {"prompt": prompt, "completion": completion, "total": total}


# ----------------------------------------------------------------- budgets


def get_budget(engagement) -> EngagementBudget | None:
    return EngagementBudget.objects.filter(engagement=engagement).first()


def usage_for_engagement(engagement) -> dict:
    agg = AgentRun.objects.filter(engagement=engagement).aggregate(
        prompt_tokens=Sum("prompt_tokens"),
        completion_tokens=Sum("completion_tokens"),
        total_tokens=Sum("total_tokens"),
        cost=Sum("estimated_cost_usd"),
    )
    return {
        "prompt_tokens": int(agg.get("prompt_tokens") or 0),
        "completion_tokens": int(agg.get("completion_tokens") or 0),
        "total_tokens": int(agg.get("total_tokens") or 0),
        "estimated_cost_usd": _quantize(_decimal(agg.get("cost"))),
    }


def _percent(used, budget) -> float | None:
    if not budget:
        return None
    return round((float(used) / float(budget)) * 100.0, 2)


def _evaluate_payload(budget: EngagementBudget | None, usage: dict) -> dict:
    if budget is None:
        return {
            "configured": False,
            "token_budget": None,
            "cost_budget_usd": None,
            "alert_threshold_percent": None,
            "hard_stop": False,
            "token_percent": None,
            "cost_percent": None,
            "token_exceeded": False,
            "cost_exceeded": False,
            "token_threshold_reached": False,
            "cost_threshold_reached": False,
            "exceeded": False,
            "threshold_reached": False,
            "blocked": False,
        }
    token_budget = budget.token_budget
    cost_budget = _decimal(budget.cost_budget_usd) if budget.cost_budget_usd is not None else None
    token_used = int(usage["total_tokens"])
    cost_used = _decimal(usage["estimated_cost_usd"])
    token_pct = _percent(token_used, token_budget) if token_budget else None
    cost_pct = _percent(cost_used, cost_budget) if cost_budget else None
    token_exceeded = bool(token_budget and token_used >= token_budget)
    cost_exceeded = bool(cost_budget is not None and cost_used >= cost_budget)
    threshold = int(budget.alert_threshold_percent or 0)
    token_threshold_reached = bool(
        token_budget and token_pct is not None and token_pct >= threshold
    )
    cost_threshold_reached = bool(
        cost_budget is not None and cost_pct is not None and cost_pct >= threshold
    )
    exceeded = token_exceeded or cost_exceeded
    return {
        "configured": True,
        "token_budget": token_budget,
        "cost_budget_usd": str(cost_budget) if cost_budget is not None else None,
        "alert_threshold_percent": threshold,
        "hard_stop": bool(budget.hard_stop),
        "token_percent": token_pct,
        "cost_percent": cost_pct,
        "token_exceeded": token_exceeded,
        "cost_exceeded": cost_exceeded,
        "token_threshold_reached": token_threshold_reached,
        "cost_threshold_reached": cost_threshold_reached,
        "exceeded": exceeded,
        "threshold_reached": token_threshold_reached or cost_threshold_reached,
        "blocked": bool(budget.hard_stop and exceeded),
    }


def budget_snapshot(engagement, *, include_alerts: bool = True) -> dict:
    budget = get_budget(engagement)
    usage = usage_for_engagement(engagement)
    payload = _evaluate_payload(budget, usage)
    payload["usage"] = {
        "prompt_tokens": usage["prompt_tokens"],
        "completion_tokens": usage["completion_tokens"],
        "total_tokens": usage["total_tokens"],
        "estimated_cost_usd": str(usage["estimated_cost_usd"]),
    }
    payload["budget_id"] = str(budget.id) if budget else None
    payload["updated_at"] = budget.updated_at.isoformat() if budget else None
    if include_alerts:
        alerts = list(
            BudgetAlert.objects.filter(engagement=engagement).order_by(
                "-created_at", "-id"
            )[:50]
        )
        payload["alerts"] = [
            {
                "id": str(alert.id),
                "kind": alert.kind,
                "message": alert.message,
                "token_usage": alert.token_usage,
                "cost_usage_usd": str(alert.cost_usage_usd),
                "token_budget": alert.token_budget,
                "cost_budget_usd": (
                    str(alert.cost_budget_usd)
                    if alert.cost_budget_usd is not None
                    else None
                ),
                "created_at": alert.created_at.isoformat(),
            }
            for alert in alerts
        ]
    return payload


def evaluate_budget(engagement, *, actor=None, trigger: str = "run_usage") -> dict:
    """Evaluate configured budgets, persist deduplicated alerts/events."""
    budget = get_budget(engagement)
    usage = usage_for_engagement(engagement)
    payload = _evaluate_payload(budget, usage)
    if budget is None:
        return payload
    # Alerts are deduplicated per budget configuration version so changing a
    # budget re-arms notifications without spamming on every run update.
    version = budget.updated_at.isoformat() if budget.updated_at else ""
    alerts_to_create: list[tuple[str, str, str]] = []
    if payload["token_exceeded"]:
        alerts_to_create.append(
            (
                "EXCEEDED",
                "token",
                f"Token budget exceeded: {usage['total_tokens']} of {budget.token_budget} tokens used.",
            )
        )
    elif payload["token_threshold_reached"]:
        alerts_to_create.append(
            (
                "THRESHOLD",
                "token",
                f"Token usage reached {payload['token_percent']}% of the configured budget.",
            )
        )
    if payload["cost_exceeded"]:
        alerts_to_create.append(
            (
                "EXCEEDED",
                "cost",
                f"Cost budget exceeded: ${_decimal(usage['estimated_cost_usd']):.6f} of ${_decimal(budget.cost_budget_usd):.6f}.",
            )
        )
    elif payload["cost_threshold_reached"]:
        alerts_to_create.append(
            (
                "THRESHOLD",
                "cost",
                f"Cost usage reached {payload['cost_percent']}% of the configured budget.",
            )
        )
    created_alerts = []
    for kind, metric, message in alerts_to_create:
        dedupe_key = (
            f"budget-alert:{engagement.id}:{budget.id}:{kind}:{metric}:{version}:{budget.token_budget}:{budget.cost_budget_usd}:{budget.alert_threshold_percent}"
        )[:200]
        with transaction.atomic():
            alert, created = BudgetAlert.objects.get_or_create(
                dedupe_key=dedupe_key,
                defaults={
                    "engagement": engagement,
                    "budget": budget,
                    "kind": kind,
                    "message": message[:500],
                    "token_usage": usage["total_tokens"],
                    "cost_usage_usd": usage["estimated_cost_usd"],
                    "token_budget": budget.token_budget,
                    "cost_budget_usd": budget.cost_budget_usd,
                },
            )
            if not created:
                continue
            created_alerts.append(alert)
            event_type = (
                "budget.exceeded" if kind == "EXCEEDED" else "budget.threshold_reached"
            )
            record_event(
                engagement=engagement,
                event_type=event_type,
                actor=actor,
                payload={
                    "alert_id": str(alert.id),
                    "kind": kind,
                    "metric": metric,
                    "message": alert.message,
                    "token_usage": alert.token_usage,
                    "cost_usage_usd": str(alert.cost_usage_usd),
                    "token_budget": alert.token_budget,
                    "cost_budget_usd": (
                        str(alert.cost_budget_usd)
                        if alert.cost_budget_usd is not None
                        else None
                    ),
                    "trigger": trigger,
                    "summary": alert.message,
                },
            )
            record_audit_event(
                engagement=engagement,
                actor=actor,
                action=EngagementAuditEvent.Action.BUDGET_ALERT,
                target_type="budget",
                target_id=str(budget.id),
                summary=alert.message,
                details={
                    "alert_id": str(alert.id),
                    "kind": kind,
                    "metric": metric,
                    "token_usage": alert.token_usage,
                    "cost_usage_usd": str(alert.cost_usage_usd),
                    "token_budget": alert.token_budget,
                    "cost_budget_usd": (
                        str(budget.cost_budget_usd)
                        if budget.cost_budget_usd is not None
                        else None
                    ),
                },
                rationale=f"Deterministic budget evaluation triggered by {trigger}.",
            )
    payload["created_alert_ids"] = [str(alert.id) for alert in created_alerts]
    return payload


def assert_budget_available(engagement) -> None:
    """Raise ``BudgetExceededError`` when a hard-stop budget blocks calls."""
    budget = get_budget(engagement)
    if budget is None or not budget.hard_stop:
        return
    usage = usage_for_engagement(engagement)
    state = _evaluate_payload(budget, usage)
    if state["blocked"]:
        if state["token_exceeded"] and state["cost_exceeded"]:
            reason = "token and cost budgets exceeded"
        elif state["token_exceeded"]:
            reason = "token budget exceeded"
        else:
            reason = "cost budget exceeded"
        raise BudgetExceededError(
            f"Engagement hard-stop budget blocks further agent model calls ({reason})."
        )


def update_budget(
    *, engagement, actor, data: dict, rationale: str = ""
) -> EngagementBudget:
    token_budget = data.get("token_budget")
    cost_budget = data.get("cost_budget_usd")
    threshold = data.get("alert_threshold_percent", 80)
    hard_stop = data.get("hard_stop", True)
    if token_budget is not None:
        if isinstance(token_budget, bool) or int(token_budget) < 0:
            raise ValidationError({"token_budget": "Must be a non-negative integer."})
        token_budget = int(token_budget)
    if cost_budget is not None and cost_budget != "":
        cost_budget = _decimal(cost_budget)
        if cost_budget < 0:
            raise ValidationError(
                {"cost_budget_usd": "Must be a non-negative amount."}
            )
        cost_budget = _quantize(cost_budget)
    else:
        cost_budget = None
    try:
        threshold = int(threshold)
    except (TypeError, ValueError) as exc:
        raise ValidationError({"alert_threshold_percent": "Must be an integer."}) from exc
    if not 1 <= threshold <= 100:
        raise ValidationError(
            {"alert_threshold_percent": "Must be between 1 and 100."}
        )
    if not isinstance(hard_stop, bool):
        raise ValidationError({"hard_stop": "Must be a boolean."})
    with transaction.atomic():
        budget, _ = EngagementBudget.objects.select_for_update().get_or_create(
            engagement=engagement,
            defaults={
                "token_budget": token_budget,
                "cost_budget_usd": cost_budget,
                "alert_threshold_percent": threshold,
                "hard_stop": hard_stop,
                "updated_by": actor if getattr(actor, "is_authenticated", False) else None,
            },
        )
        before = {
            "token_budget": budget.token_budget,
            "cost_budget_usd": (
                str(budget.cost_budget_usd)
                if budget.cost_budget_usd is not None
                else None
            ),
            "alert_threshold_percent": budget.alert_threshold_percent,
            "hard_stop": budget.hard_stop,
        }
        budget.token_budget = token_budget
        budget.cost_budget_usd = cost_budget
        budget.alert_threshold_percent = threshold
        budget.hard_stop = hard_stop
        if getattr(actor, "is_authenticated", False):
            budget.updated_by = actor
        budget.save()
        after = {
            "token_budget": budget.token_budget,
            "cost_budget_usd": (
                str(budget.cost_budget_usd)
                if budget.cost_budget_usd is not None
                else None
            ),
            "alert_threshold_percent": budget.alert_threshold_percent,
            "hard_stop": budget.hard_stop,
        }
        record_audit_event(
            engagement=engagement,
            actor=actor,
            action=EngagementAuditEvent.Action.BUDGET_UPDATED,
            target_type="budget",
            target_id=str(budget.id),
            summary="Updated engagement agent token/cost budget.",
            details={"before": before, "after": after},
            rationale=rationale,
        )
        record_event(
            engagement=engagement,
            event_type="budget.updated",
            actor=actor,
            payload={
                "budget_id": str(budget.id),
                "before": before,
                "after": after,
                "summary": "Updated engagement agent token/cost budget.",
            },
        )
    evaluate_budget(engagement, actor=actor, trigger="budget_update")
    return budget


# -------------------------------------------------------------- run accounting


def record_run_usage(
    *,
    run_id,
    usage: dict | None,
    latency_ms: int | None = None,
    metrics_patch: dict | None = None,
) -> AgentRun:
    """Persist accumulated usage, estimated cost, latency, and metrics."""
    def apply():
        with transaction.atomic():
            run = AgentRun.objects.select_related("engagement").get(pk=run_id)
            counts = extract_token_counts(usage)
            cost = estimate_cost(
                provider=run.provider,
                model=run.model,
                prompt_tokens=counts["prompt"],
                completion_tokens=counts["completion"],
            )
            metrics = dict(run.metrics or {})
            if metrics_patch:
                for key, value in sanitize_data(metrics_patch).items():
                    if key in ("provider_calls", "tool_calls", "retries", "rate_limits", "errors"):
                        if isinstance(value, dict) and isinstance(metrics.get(key), dict):
                            merged = dict(metrics[key])
                            for sub_key, sub_val in value.items():
                                if isinstance(sub_val, (int, float)) and not isinstance(sub_val, bool):
                                    merged[sub_key] = int(merged.get(sub_key, 0)) + int(sub_val)
                                else:
                                    merged[sub_key] = sub_val
                            metrics[key] = merged
                        else:
                            metrics[key] = value
                    else:
                        metrics[key] = value
            rates = pricing_for(run.provider, run.model)
            metrics["pricing"] = {
                "input_per_million": str(rates["input_per_token"] * Decimal(1_000_000)),
                "output_per_million": str(rates["output_per_token"] * Decimal(1_000_000)),
                "source": rates["source"],
            }
            run.usage = sanitize_data(usage or {})
            run.prompt_tokens = counts["prompt"]
            run.completion_tokens = counts["completion"]
            run.total_tokens = counts["total"]
            run.estimated_cost_usd = cost
            if latency_ms is not None:
                run.latency_ms = int(latency_ms)
            run.metrics = metrics
            run.save(
                update_fields=[
                    "usage",
                    "prompt_tokens",
                    "completion_tokens",
                    "total_tokens",
                    "estimated_cost_usd",
                    "latency_ms",
                    "metrics",
                    "updated_at",
                ]
            )
            return run

    run = _retry_locked(apply)
    evaluate_budget(run.engagement, trigger="run_usage")
    return run


def record_run_metrics(*, run_id, metrics_patch: dict) -> AgentRun:
    def apply():
        with transaction.atomic():
            run = AgentRun.objects.get(pk=run_id)
            metrics = dict(run.metrics or {})
            for key, value in metrics_patch.items():
                if key in ("provider_calls", "tool_calls", "retries", "rate_limits", "errors"):
                    merged = dict(metrics.get(key) or {})
                    for sub_key, sub_val in (value or {}).items():
                        if isinstance(sub_val, (int, float)) and not isinstance(sub_val, bool):
                            merged[sub_key] = int(merged.get(sub_key, 0)) + int(sub_val)
                        else:
                            merged[sub_key] = sub_val
                    metrics[key] = merged
                else:
                    metrics[key] = value
            run.metrics = sanitize_data(metrics)
            run.save(update_fields=["metrics", "updated_at"])
            return run

    return _retry_locked(apply)


def append_run_stream(*, run_id, delta: str, round_index: int = 0, replace_round: bool = False) -> AgentRun:
    """Append streamed model text and emit a durable notification event."""
    if not delta:
        return AgentRun.objects.get(pk=run_id)

    def apply():
        with transaction.atomic():
            run = AgentRun.objects.select_related("engagement").get(pk=run_id)
            text = run.stream_text or ""
            if replace_round:
                text = delta
            else:
                text = (text + delta)[-MAX_STREAM_TEXT_CHARS:]
            run.stream_text = text
            run.save(update_fields=["stream_text", "updated_at"])
            record_event(
                engagement=run.engagement,
                event_type="agent_run.stream",
                payload={
                    "run_id": str(run.id),
                    "round_index": round_index,
                    "delta": sanitize_text(delta, max_length=4000),
                    "stream_length": len(text),
                    "status": run.status,
                    "summary": f"Streaming output from {run.agent_id or 'agent'}.",
                },
                correlation_id=str(run.correlation_id),
                task_id=run.task_id,
                agent_run_id=run.id,
            )
            return run

    return _retry_locked(apply)


# ------------------------------------------------------------ run controls


def cancel_run_control(*, run_id, actor, rationale: str = "") -> AgentRun:
    """Human operator cancellation for an active agent run and its task."""
    from rest_framework.exceptions import PermissionDenied

    from apps.accounts.permissions import can_manage_tasks
    from apps.approvals.models import ApprovalRequest

    now = timezone.now()
    rationale_text = sanitize_text((rationale or "").strip(), max_length=2000)

    def apply():
        with transaction.atomic():
            run = (
                AgentRun.objects.select_for_update()
                .select_related("task", "engagement")
                .get(pk=run_id)
            )
            if not can_manage_tasks(actor, run.engagement):
                raise PermissionDenied(
                    "Only engagement leads and operators may cancel agent runs."
                )
            if run.status in (
                AgentRun.Status.COMPLETED,
                AgentRun.Status.FAILED,
                AgentRun.Status.TIMED_OUT,
                AgentRun.Status.INTERRUPTED,
                AgentRun.Status.CANCELLED,
            ):
                raise ValidationError(
                    {"status": f"Agent run is already {run.status} and cannot be cancelled."}
                )
            correlation_id = str(run.correlation_id)
            task = run.task
            if task is not None and task.status not in (
                Task.Status.COMPLETED,
                Task.Status.FAILED,
                Task.Status.CANCELLED,
            ):
                before_task = task.status
                task.status = Task.Status.CANCELLED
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
                    engagement=run.engagement,
                    actor=actor,
                    action=EngagementAuditEvent.Action.TASK_STATUS_CHANGED,
                    target_type="task",
                    target_id=str(task.id),
                    summary=f"Cancelled task '{task.title}' by operator control.",
                    details={
                        "task_id": str(task.id),
                        "before": {"status": before_task},
                        "after": {"status": task.status},
                        "changed_fields": ["status"],
                        "agent_run_id": str(run.id),
                    },
                    rationale=rationale_text or "Operator cancelled the agent run.",
                    correlation_id=correlation_id,
                )
                record_event(
                    engagement=run.engagement,
                    event_type="task.status_changed",
                    actor=actor,
                    payload={
                        "task_id": str(task.id),
                        "before": {"status": before_task},
                        "after": {"status": task.status},
                        "changed_fields": ["status"],
                        "agent_run_id": str(run.id),
                        "summary": f"Cancelled task '{task.title}' by operator control.",
                    },
                    correlation_id=correlation_id,
                    task_id=task.id,
                )
            run.status = AgentRun.Status.CANCELLED
            run.finished_at = now
            run.error_message = rationale_text or "Cancelled by operator."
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
            # Cancel pending action-bound gates tied to this run so nothing
            # resumes the branch after an explicit cancellation.
            pending = ApprovalRequest.objects.filter(
                engagement=run.engagement,
                agent_run=run,
                status=ApprovalRequest.Status.PENDING,
            )
            for approval in pending:
                approval.status = ApprovalRequest.Status.CANCELLED
                approval.decided_at = now
                approval.save(update_fields=["status", "decided_at", "updated_at"])
            record_audit_event(
                engagement=run.engagement,
                actor=actor,
                action=EngagementAuditEvent.Action.AGENT_RUN_CANCELLED,
                target_type="agent_run",
                target_id=str(run.id),
                summary=f"Cancelled agent run {run.id} ({run.agent_id or 'agent'}).",
                details={
                    "run_id": str(run.id),
                    "task_id": str(run.task_id) if run.task_id else None,
                    "previous_status": "ACTIVE",
                    "cancelled_approvals": [str(item.id) for item in pending],
                },
                rationale=rationale_text or "Operator cancelled the agent run.",
                correlation_id=correlation_id,
            )
            record_event(
                engagement=run.engagement,
                event_type="agent_run.cancelled",
                actor=actor,
                payload={
                    "run_id": str(run.id),
                    "task_id": str(run.task_id) if run.task_id else None,
                    "status": run.status,
                    "error": run.error_message,
                    "source": "operator_control",
                    "summary": f"Cancelled agent run for task '{task.title if task else '(none)'}'.",
                },
                correlation_id=correlation_id,
                task_id=run.task_id,
                agent_run_id=run.id,
            )
            _record_control_decision(
                engagement=run.engagement,
                key=f"run-cancel:{run.id}",
                action=OrchestrationDecision.Action.RUN_CANCELLED,
                rationale=rationale_text or "Operator cancelled the agent run.",
                details={"run_id": str(run.id), "task_id": str(run.task_id) if run.task_id else None},
                task=task,
            )
            return run

    return _retry_locked(apply)


def requeue_run_control(*, run_id, actor, rationale: str = "") -> dict:
    """Requeue the task behind a finishe/failed/cancelled run as a new attempt."""
    from rest_framework.exceptions import PermissionDenied

    from apps.accounts.permissions import can_manage_tasks

    rationale_text = sanitize_text((rationale or "").strip(), max_length=2000)
    now = timezone.now()

    def apply():
        with transaction.atomic():
            run = (
                AgentRun.objects.select_for_update()
                .select_related("task", "engagement")
                .get(pk=run_id)
            )
            if not can_manage_tasks(actor, run.engagement):
                raise PermissionDenied(
                    "Only engagement leads and operators may requeue agent runs."
                )
            task = run.task
            if task is None:
                raise ValidationError(
                    {"task": "Agent run is not linked to a task and cannot be requeued."}
                )
            if task.status in (Task.Status.COMPLETED, Task.Status.QUEUED, Task.Status.CLAIMED, Task.Status.RUNNING, Task.Status.WAITING_FOR_APPROVAL):
                raise ValidationError(
                    {"status": f"Task is {task.status} and cannot be requeued from this run."}
                )
            if run.status not in (
                AgentRun.Status.FAILED,
                AgentRun.Status.TIMED_OUT,
                AgentRun.Status.CANCELLED,
                AgentRun.Status.INTERRUPTED,
            ):
                raise ValidationError(
                    {"status": f"Agent run is {run.status}; only failed, timed out, interrupted, or cancelled runs can be requeued."}
                )
            if AgentRun.objects.filter(
                task=task,
                status__in=(
                    AgentRun.Status.CLAIMED,
                    AgentRun.Status.RUNNING,
                    AgentRun.Status.WAITING_FOR_INPUT,
                    AgentRun.Status.WAITING_FOR_APPROVAL,
                ),
            ).exists():
                raise ValidationError(
                    {"run": "Task already has an active agent run."}
                )
            before_status = task.status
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
            correlation_id = str(run.correlation_id)
            record_audit_event(
                engagement=run.engagement,
                actor=actor,
                action=EngagementAuditEvent.Action.TASK_STATUS_CHANGED,
                target_type="task",
                target_id=str(task.id),
                summary=f"Requeued task '{task.title}' by operator control.",
                details={
                    "task_id": str(task.id),
                    "before": {"status": before_status},
                    "after": {"status": task.status},
                    "changed_fields": ["status"],
                    "source_agent_run_id": str(run.id),
                },
                rationale=rationale_text or "Operator requeued the failed run.",
                correlation_id=correlation_id,
            )
            record_event(
                engagement=run.engagement,
                event_type="task.status_changed",
                actor=actor,
                payload={
                    "task_id": str(task.id),
                    "before": {"status": before_status},
                    "after": {"status": task.status},
                    "changed_fields": ["status"],
                    "source_agent_run_id": str(run.id),
                    "summary": f"Requeued task '{task.title}' by operator control.",
                },
                correlation_id=correlation_id,
                task_id=task.id,
            )
            record_audit_event(
                engagement=run.engagement,
                actor=actor,
                action=EngagementAuditEvent.Action.AGENT_RUN_REQUEUED,
                target_type="agent_run",
                target_id=str(run.id),
                summary=f"Requeued task '{task.title}' from agent run {run.id}.",
                details={
                    "run_id": str(run.id),
                    "task_id": str(task.id),
                    "source_run_status": run.status,
                    "next_attempt": task.attempt_count + 1,
                },
                rationale=rationale_text or "Operator requeued the failed run.",
                correlation_id=correlation_id,
            )
            record_event(
                engagement=run.engagement,
                event_type="agent_run.requeued",
                actor=actor,
                payload={
                    "run_id": str(run.id),
                    "task_id": str(task.id),
                    "next_attempt": task.attempt_count + 1,
                    "summary": f"Requeued task '{task.title}' after run {run.id}.",
                },
                correlation_id=correlation_id,
                task_id=task.id,
                agent_run_id=run.id,
            )
            _record_control_decision(
                engagement=run.engagement,
                key=f"run-requeue:{run.id}:{task.attempt_count}",
                action=OrchestrationDecision.Action.RUN_REQUEUED,
                rationale=rationale_text or "Operator requeued the failed run.",
                details={
                    "source_run_id": str(run.id),
                    "task_id": str(task.id),
                    "next_attempt": task.attempt_count + 1,
                },
                task=task,
            )
            return {"run": run, "task": task, "next_attempt": task.attempt_count + 1}

    result = _retry_locked(apply)
    result["run"].refresh_from_db()
    result["task"].refresh_from_db()
    return result


def _record_control_decision(
    *, engagement, key, action, rationale, details, task=None
) -> None:
    OrchestrationDecision.objects.get_or_create(
        idempotency_key=key[:200],
        defaults={
            "engagement": engagement,
            "action": action,
            "rationale": sanitize_text(rationale, max_length=2000),
            "details": sanitize_data(details),
            "task": task,
        },
    )


# -------------------------------------------------------------- timeline


def run_timeline(run: AgentRun) -> list[dict]:
    from apps.events.models import Event
    from apps.executions.models import ToolInvocation

    events = Event.objects.filter(
        engagement_id=run.engagement_id, agent_run_id=run.id
    ).order_by("created_at", "id")
    timeline = []
    for event in events:
        payload = event.payload if isinstance(event.payload, dict) else {}
        timeline.append(
            {
                "kind": "event",
                "id": str(event.id),
                "event_type": event.event_type,
                "timestamp": event.created_at.isoformat(),
                "summary": str(payload.get("summary") or event.event_type)[:500],
                "data": sanitize_data(payload),
            }
        )
    for invocation in ToolInvocation.objects.filter(
        engagement_id=run.engagement_id, agent_run_id=run.id
    ).order_by("started_at", "id"):
        timeline.append(
            {
                "kind": "tool",
                "id": str(invocation.id),
                "event_type": "tool.invocation",
                "timestamp": (
                    invocation.started_at.isoformat()
                    if invocation.started_at
                    else run.created_at.isoformat()
                ),
                "summary": f"Tool '{invocation.tool_id}' {invocation.status}.",
                "data": {
                    "tool_id": invocation.tool_id,
                    "status": invocation.status,
                    "exit_code": invocation.exit_code,
                    "targets": list(invocation.targets or []),
                    "arguments": sanitize_data(invocation.arguments or {}),
                    "error": invocation.error_message,
                },
            }
        )
    timeline.sort(key=lambda item: item["timestamp"])
    return timeline


def observability_summary(engagement) -> dict:
    """Aggregate run latency, token/cost usage, and provider risk metrics."""
    runs = AgentRun.objects.filter(engagement=engagement)
    status_counts = {
        status: runs.filter(status=status).count()
        for status in AgentRun.Status.values
    }
    runs_with_latency = runs.filter(latency_ms__isnull=False)
    latency_values = list(
        runs_with_latency.values_list("latency_ms", flat=True)
    )
    avg_latency = (
        round(sum(latency_values) / len(latency_values), 2)
        if latency_values
        else None
    )
    metric_totals = {
        "provider_calls": 0,
        "provider_retries": 0,
        "rate_limits": 0,
        "tool_calls": 0,
        "tool_failures": 0,
        "errors": 0,
        "provider_latency_ms": 0,
    }
    per_agent: dict[str, dict] = {}
    for run in runs.only(
        "agent_id",
        "agent_role",
        "metrics",
        "total_tokens",
        "estimated_cost_usd",
        "status",
    ):
        metrics = run.metrics if isinstance(run.metrics, dict) else {}
        provider_calls = metrics.get("provider_calls") if isinstance(metrics.get("provider_calls"), dict) else {}
        tool_calls = metrics.get("tool_calls") if isinstance(metrics.get("tool_calls"), dict) else {}
        retries = metrics.get("retries") if isinstance(metrics.get("retries"), dict) else {}
        rate_limits = metrics.get("rate_limits") if isinstance(metrics.get("rate_limits"), dict) else {}
        errors = metrics.get("errors") if isinstance(metrics.get("errors"), dict) else {}

        def _int(value):
            return int(value) if isinstance(value, (int, float)) and not isinstance(value, bool) else 0

        calls_count = _int(provider_calls.get("total"))
        metric_totals["provider_calls"] += calls_count
        metric_totals["provider_retries"] += _int(retries.get("total"))
        metric_totals["rate_limits"] += _int(rate_limits.get("total"))
        metric_totals["tool_calls"] += _int(tool_calls.get("total"))
        metric_totals["tool_failures"] += _int(tool_calls.get("failed"))
        metric_totals["errors"] += _int(errors.get("total"))
        metric_totals["provider_latency_ms"] += _int(
            provider_calls.get("latency_ms_total")
        )
        key = run.agent_id or run.agent_role or "unassigned"
        bucket = per_agent.setdefault(
            key,
            {
                "agent_id": run.agent_id,
                "agent_role": run.agent_role,
                "run_count": 0,
                "completed": 0,
                "failed": 0,
                "total_tokens": 0,
                "estimated_cost_usd": "0.000000",
                "provider_calls": 0,
                "rate_limits": 0,
            },
        )
        bucket["run_count"] += 1
        if run.status == AgentRun.Status.COMPLETED:
            bucket["completed"] += 1
        elif run.status in (
            AgentRun.Status.FAILED,
            AgentRun.Status.TIMED_OUT,
        ):
            bucket["failed"] += 1
        bucket["total_tokens"] += int(run.total_tokens or 0)
        bucket["estimated_cost_usd"] = str(
            _quantize(_decimal(bucket["estimated_cost_usd"]) + _decimal(run.estimated_cost_usd))
        )
        bucket["provider_calls"] += calls_count
        bucket["rate_limits"] += _int(rate_limits.get("total"))
    usage = usage_for_engagement(engagement)
    budget = budget_snapshot(engagement)
    cost_per_token = None
    if usage["total_tokens"]:
        cost_per_token = str(
            _quantize(_decimal(usage["estimated_cost_usd"]) / usage["total_tokens"])
        )
    return {
        "engagement_id": str(engagement.id),
        "run_counts": status_counts,
        "total_runs": runs.count(),
        "latency_ms": {
            "average": avg_latency,
            "max": max(latency_values) if latency_values else None,
            "min": min(latency_values) if latency_values else None,
            "samples": len(latency_values),
        },
        "usage": {
            "prompt_tokens": usage["prompt_tokens"],
            "completion_tokens": usage["completion_tokens"],
            "total_tokens": usage["total_tokens"],
            "estimated_cost_usd": str(usage["estimated_cost_usd"]),
            "cost_per_token_usd": cost_per_token,
        },
        "metrics": metric_totals,
        "per_agent": sorted(per_agent.values(), key=lambda item: item["agent_id"] or ""),
        "budget": budget,
        "pricing_configured": bool(
            getattr(settings, "METIS_PROVIDER_PRICING", None)
        ),
    }
