"""Durable recon coverage, dedupe, retry, and escalation services (#59).

Coverage rows are the single source of truth for recon progress:

* one row per approved ``ReconCandidate`` (scope kickoff recon), and
* one row per normalized target/role/scheme/auth follow-up branch.

The orchestrator updates rows idempotently from durable task/run state,
records an audit and event for every actual transition, retries transient
failures through the bounded task retry policy, and escalates exhausted or
blocked branches through an action-bound human-attention request.
"""

from __future__ import annotations

import hashlib
import json

from apps.engagements.audit import record_audit_event
from apps.engagements.models import (
    Engagement,
    EngagementAuditEvent,
    ReconCandidate,
    ReconCoverage,
)
from apps.events.sanitize import sanitize_data, sanitize_text
from apps.events.services import record_event
from apps.targets.auth import (
    ANONYMOUS_AUTH_ALIASES,
    ANONYMOUS_AUTH_CONTEXT,
    normalize_auth_context,
)
from apps.tasks.models import Task
from django.db import IntegrityError, transaction
from django.utils import timezone

from .models import AgentRun, OrchestrationDecision

UNRESOLVED_STATUSES = frozenset(
    {
        ReconCoverage.Status.PENDING,
        ReconCoverage.Status.IN_PROGRESS,
        ReconCoverage.Status.RETRYING,
        ReconCoverage.Status.PARTIAL,
        ReconCoverage.Status.BLOCKED,
        ReconCoverage.Status.FAILED,
        ReconCoverage.Status.ABANDONED,
    }
)
BLOCKING_STATUSES = frozenset(
    {
        ReconCoverage.Status.BLOCKED,
        ReconCoverage.Status.FAILED,
        ReconCoverage.Status.ABANDONED,
    }
)


def _decision_key(prefix: str, engagement_id, suffix: str) -> str:
    return f"{prefix}:{engagement_id}:{suffix}"[:200]


def _branch_digest(branch_key: str) -> str:
    return hashlib.sha256(branch_key.encode("utf-8")).hexdigest()[:16]


def scope_branch_key(engagement, candidate: ReconCandidate) -> str:
    digest = hashlib.sha256(candidate.key.encode("utf-8")).hexdigest()[:24]
    return f"recon-scope:{engagement.id}:{digest}"[:200]


def _canonical_variant_auth(scheme: str, auth_context: str) -> str:
    """Normalize auth for identity while keeping generic (no variant) branches.

    An omitted scheme+auth pair represents the generic follow-up branch. Once a
    scheme or auth context is present, blank/unauthenticated aliases canonicalize
    to the shared anonymous context (#86).
    """
    scheme_value = (scheme or "").strip().lower()
    raw_auth = (auth_context or "").strip().lower()
    if not scheme_value and not raw_auth:
        return ""
    return normalize_auth_context(raw_auth)


def _follow_up_branch_key_raw(
    engagement,
    target_id,
    agent_role: str,
    *,
    scheme: str,
    auth_context: str,
) -> str:
    base = f"followup:{engagement.id}:{target_id}:{agent_role}"
    scheme = (scheme or "").strip().lower()
    auth_context = (auth_context or "").strip().lower()
    if not scheme and not auth_context:
        return base[:200]
    auth_digest = (
        hashlib.sha256(auth_context.encode("utf-8")).hexdigest()[:12]
        if auth_context
        else ""
    )
    variant = f"{scheme or 'any'}:{auth_digest or 'default'}"
    return f"{base}:{variant}"[:200]


def follow_up_branch_key(
    engagement,
    target_id,
    agent_role: str,
    *,
    scheme: str = "",
    auth_context: str = "",
) -> str:
    return _follow_up_branch_key_raw(
        engagement,
        target_id,
        agent_role,
        scheme=(scheme or "").strip().lower(),
        auth_context=_canonical_variant_auth(scheme, auth_context),
    )


def _legacy_follow_up_branch_keys(
    engagement,
    target_id,
    agent_role: str,
    *,
    scheme: str,
    auth_context: str,
) -> list[str]:
    canonical_key = follow_up_branch_key(
        engagement,
        target_id,
        agent_role,
        scheme=scheme,
        auth_context=auth_context,
    )
    if auth_context != ANONYMOUS_AUTH_CONTEXT:
        return []
    keys: list[str] = []
    for alias in sorted(ANONYMOUS_AUTH_ALIASES):
        raw_alias = (alias or "").strip().lower()
        key = _follow_up_branch_key_raw(
            engagement,
            target_id,
            agent_role,
            scheme=(scheme or "").strip().lower(),
            auth_context=raw_alias,
        )
        if key != canonical_key and key not in keys:
            keys.append(key)
    return keys


def coverage_snapshot(coverage: ReconCoverage) -> dict:
    return {
        "id": str(coverage.id),
        "stage": coverage.stage,
        "branch_key": coverage.branch_key,
        "status": coverage.status,
        "reason": coverage.reason,
        "candidate_id": str(coverage.candidate_id) if coverage.candidate_id else None,
        "target_id": str(coverage.target_id) if coverage.target_id else None,
        "task_id": str(coverage.task_id) if coverage.task_id else None,
        "attention_request_id": (
            str(coverage.attention_request_id)
            if coverage.attention_request_id
            else None
        ),
        "agent_role": coverage.agent_role,
        "variant_scheme": coverage.variant_scheme,
        "variant_auth": coverage.variant_auth,
        "observed_hosts": list(coverage.observed_hosts or []),
        "observed_urls": list(coverage.observed_urls or []),
        "observed_endpoint_ids": list(coverage.observed_endpoint_ids or []),
        "observed_ports": list(coverage.observed_ports or []),
        "delivered_endpoint_ids": list(coverage.delivered_endpoint_ids or []),
        "delivered_ports": list(coverage.delivered_ports or []),
        "skipped": list(coverage.skipped or []),
        "retry_count": coverage.retry_count,
        "provenance": dict(coverage.provenance or {}),
        "metadata": dict(coverage.metadata or {}),
    }


def _merge_scalar_list(existing, incoming, *, limit: int = 200) -> list:
    merged = []
    for item in [*(existing or []), *(incoming or [])]:
        if item in (None, ""):
            continue
        if isinstance(item, dict):
            normalized = sanitize_data(item)
        elif isinstance(item, (int, float, bool)):
            normalized = item
        else:
            normalized = sanitize_text(str(item), max_length=500)
        if normalized not in merged:
            merged.append(normalized)
        if len(merged) >= limit:
            break
    return merged


def transition_coverage(
    coverage: ReconCoverage,
    *,
    status: str | None = None,
    reason: str | None = None,
    actor=None,
    rationale: str = "",
    decision_action: str | None = None,
    event_type: str | None = None,
    audit_action: str | None = None,
    updates: dict | None = None,
) -> tuple[ReconCoverage, bool]:
    """Apply a concurrency-safe coverage transition and audit actual changes."""
    with transaction.atomic():
        current = ReconCoverage.objects.select_for_update().get(pk=coverage.pk)
        before = coverage_snapshot(current)
        desired: dict = {}
        if status is not None and status != current.status:
            desired["status"] = status
        if reason is not None:
            clean_reason = sanitize_text(reason, max_length=2000)
            if clean_reason != current.reason:
                desired["reason"] = clean_reason
        for field, value in (updates or {}).items():
            if field in {"status", "reason"}:
                continue
            if value is None:
                continue
            if isinstance(value, list):
                # Keep explicit ordering for delivered/observed lists but strip
                # duplicates so repeated sweeps converge to the same value.
                normalized = _merge_scalar_list([], value)
            elif isinstance(value, dict):
                normalized = sanitize_data(value)
                if not isinstance(normalized, dict):
                    normalized = {}
            else:
                normalized = value
            current_value = getattr(current, field, None)
            if current_value != normalized:
                desired[field] = normalized
        if not desired:
            coverage.refresh_from_db()
            return coverage, False

        for field, value in desired.items():
            setattr(current, field, value)
        current.last_transition_at = timezone.now()
        update_fields = [*desired.keys(), "last_transition_at", "updated_at"]
        current.save(update_fields=update_fields)
        after = coverage_snapshot(current)
        changed_fields = sorted(desired.keys())
        decision_action = decision_action or (
            OrchestrationDecision.Action.RECON_COVERAGE_UPDATED
        )
        if current.status == ReconCoverage.Status.RETRYING and "status" in changed_fields:
            decision_action = OrchestrationDecision.Action.RECON_RETRY_SCHEDULED
        if current.status in BLOCKING_STATUSES and (
            "status" in changed_fields
            or decision_action == OrchestrationDecision.Action.RECON_ESCALATED
        ):
            audit_action = audit_action or EngagementAuditEvent.Action.RECON_ESCALATED
        if decision_action == OrchestrationDecision.Action.RECON_ESCALATED:
            audit_action = audit_action or EngagementAuditEvent.Action.RECON_ESCALATED
            event_type = event_type or "recon.coverage.escalated"
        audit_action = audit_action or EngagementAuditEvent.Action.RECON_COVERAGE_UPDATED
        event_type = event_type or "recon.coverage.updated"
        summary = (
            f"Recon coverage {current.branch_key} updated "
            f"({current.status}): {sanitize_text(current.reason, max_length=180)}"
        ).strip()
        details = {
            "coverage": after,
            "changed_fields": changed_fields,
            "before_status": before["status"],
        }
        record_audit_event(
            engagement=current.engagement,
            actor=actor,
            action=audit_action,
            target_type="recon_coverage",
            target_id=str(current.id),
            summary=summary,
            details=details,
            rationale=rationale or current.reason,
        )
        record_event(
            engagement=current.engagement,
            event_type=event_type,
            actor=actor,
            payload={
                **details,
                "summary": summary,
            },
            task_id=current.task_id,
        )
        digest = hashlib.sha256(
            json.dumps(
                {
                    "status": current.status,
                    "reason": current.reason,
                    "changed": changed_fields,
                    "task_id": after["task_id"],
                    "retry_count": current.retry_count,
                    "at": current.last_transition_at.isoformat(),
                },
                sort_keys=True,
                default=str,
            ).encode("utf-8")
        ).hexdigest()[:16]
        OrchestrationDecision.objects.get_or_create(
            idempotency_key=_decision_key(
                "recon-coverage",
                current.engagement_id,
                f"{_branch_digest(current.branch_key)}:{current.status}:{digest}",
            ),
            defaults={
                "engagement": current.engagement,
                "action": decision_action,
                "rationale": sanitize_text(
                    rationale or summary, max_length=2000
                ),
                "details": sanitize_data(
                    {
                        **details,
                        "branch_key": current.branch_key,
                        "stage": current.stage,
                        "status": current.status,
                    }
                ),
                "task": current.task,
            },
        )
        coverage.refresh_from_db()
        return coverage, True


def _get_or_create_coverage(
    *,
    engagement: Engagement,
    branch_key: str,
    stage: str,
    defaults: dict,
) -> ReconCoverage:
    coverage = ReconCoverage.objects.filter(
        engagement=engagement, branch_key=branch_key
    ).first()
    if coverage is not None:
        return coverage
    try:
        with transaction.atomic():
            coverage = ReconCoverage.objects.create(
                engagement=engagement,
                branch_key=branch_key,
                stage=stage,
                **defaults,
            )
            return coverage
    except IntegrityError:
        return ReconCoverage.objects.get(
            engagement=engagement, branch_key=branch_key
        )


def ensure_scope_coverage(
    *, candidate: ReconCandidate, actor=None
) -> ReconCoverage:
    """Create/update the coverage row for one approved scope candidate."""
    engagement = candidate.engagement
    branch_key = scope_branch_key(engagement, candidate)
    coverage = _get_or_create_coverage(
        engagement=engagement,
        branch_key=branch_key,
        stage=ReconCoverage.Stage.SCOPE,
        defaults={
            "candidate": candidate,
            "observed_hosts": [candidate.value],
            "observed_urls": (
                [candidate.value]
                if candidate.kind == ReconCandidate.Kind.URL_PREFIX
                else []
            ),
        },
    )
    updates = {
        "candidate": candidate,
        "observed_hosts": [candidate.value],
        "observed_urls": (
            [candidate.value]
            if candidate.kind == ReconCandidate.Kind.URL_PREFIX
            else []
        ),
    }
    if candidate.state == ReconCandidate.State.PENDING_APPROVAL:
        metadata = dict(coverage.metadata or {})
        if candidate.approval_id:
            metadata["approval_id"] = str(candidate.approval_id)
        metadata["candidate_state"] = candidate.state
        skipped = _merge_scalar_list(
            coverage.skipped,
            [
                {
                    "candidate_id": str(candidate.id),
                    "value": candidate.value,
                    "reason": candidate.reason
                    or "Scope expansion pending human approval.",
                }
            ],
        )
        pending_updates = {
            **updates,
            "metadata": metadata,
            "skipped": skipped,
        }
        if candidate.approval_id:
            pending_updates["attention_request"] = candidate.approval
        coverage, _ = transition_coverage(
            coverage,
            status=ReconCoverage.Status.BLOCKED,
            reason=candidate.reason or "Scope expansion pending human approval.",
            actor=actor,
            decision_action=OrchestrationDecision.Action.RECON_CANDIDATE_GATED,
            event_type="recon.coverage.blocked",
            audit_action=EngagementAuditEvent.Action.RECON_CANDIDATE_GATED,
            updates=pending_updates,
        )
    elif candidate.state == ReconCandidate.State.REJECTED:
        skipped = _merge_scalar_list(
            coverage.skipped,
            [
                {
                    "candidate_id": str(candidate.id),
                    "value": candidate.value,
                    "reason": candidate.reason or "Candidate rejected.",
                }
            ],
        )
        coverage, _ = transition_coverage(
            coverage,
            status=ReconCoverage.Status.SKIPPED,
            reason=candidate.reason or "Candidate rejected by scope validation.",
            actor=actor,
            decision_action=OrchestrationDecision.Action.RECON_CANDIDATE_REJECTED,
            event_type="recon.coverage.skipped",
            audit_action=EngagementAuditEvent.Action.RECON_CANDIDATE_REJECTED,
            updates={**updates, "skipped": skipped},
        )
    elif candidate.state == ReconCandidate.State.EXPANDED:
        coverage, _ = transition_coverage(
            coverage,
            status=ReconCoverage.Status.SKIPPED,
            reason="Expansion marker expanded into bounded candidates.",
            actor=actor,
            updates={**updates, "metadata": {"candidate_state": candidate.state}},
        )
    else:
        coverage, _ = transition_coverage(
            coverage,
            actor=actor,
            updates={
                **updates,
                "metadata": {
                    **dict(coverage.metadata or {}),
                    "candidate_state": candidate.state,
                },
            },
        )
    return coverage


def find_or_create_follow_up_coverage(
    *,
    engagement: Engagement,
    target,
    agent_role: str,
    scheme: str = "",
    auth_context: str = "",
    actor=None,
) -> ReconCoverage:
    """Return the normalized coverage branch for a target/role/variant.

    A generic branch created from a port/host observation (no endpoint yet) is
    adopted by the first endpoint variant so existing observations merge into
    one follow-up task. Later scheme/auth variants get their own branch.
    """
    scheme = (scheme or "").strip().lower()
    auth_context = _canonical_variant_auth(scheme, auth_context)
    branch_key = follow_up_branch_key(
        engagement,
        target.id,
        agent_role,
        scheme=scheme,
        auth_context=auth_context,
    )
    coverage = ReconCoverage.objects.filter(
        engagement=engagement, branch_key=branch_key
    ).first()
    if coverage is None:
        legacy_keys = _legacy_follow_up_branch_keys(
            engagement,
            target.id,
            agent_role,
            scheme=scheme,
            auth_context=auth_context,
        )
        if legacy_keys:
            coverage = (
                ReconCoverage.objects.filter(
                    engagement=engagement,
                    stage=ReconCoverage.Stage.FOLLOW_UP,
                    branch_key__in=legacy_keys,
                )
                .order_by("created_at", "id")
                .first()
            )
    if coverage is not None:
        return coverage
    if scheme or auth_context:
        generic_key = follow_up_branch_key(engagement, target.id, agent_role)
        generic = ReconCoverage.objects.filter(
            engagement=engagement,
            branch_key=generic_key,
            stage=ReconCoverage.Stage.FOLLOW_UP,
            target=target,
            agent_role=agent_role,
        ).first()
        if (
            generic is not None
            and not generic.variant_scheme
            and not generic.variant_auth
            and not generic.observed_endpoint_ids
        ):
            return generic
    coverage = _get_or_create_coverage(
        engagement=engagement,
        branch_key=branch_key,
        stage=ReconCoverage.Stage.FOLLOW_UP,
        defaults={
            "target": target,
            "agent_role": agent_role,
            "variant_scheme": scheme,
            "variant_auth": auth_context,
            "observed_hosts": [target.identifier],
        },
    )
    if coverage.target_id is None or coverage.agent_role == "":
        coverage, _ = transition_coverage(
            coverage,
            actor=actor,
            updates={
                "target": target,
                "agent_role": agent_role,
                "variant_scheme": scheme,
                "variant_auth": auth_context,
                "observed_hosts": [target.identifier],
            },
        )
    return coverage


def record_follow_up_provenance(
    *,
    coverage: ReconCoverage,
    event,
    evidence_refs: list[str],
    observed_endpoint_ids: list[str],
    observed_urls: list[str],
    observed_ports: list[int],
    skipped: list[dict] | None = None,
    actor=None,
) -> ReconCoverage:
    """Attach newly observed provenance/coverage to a follow-up branch."""
    provenance = dict(coverage.provenance or {})
    existing_event_ids = list(provenance.get("event_ids") or [])
    event_id = str(event.id) if event else None
    is_new_event = event_id is None or event_id not in existing_event_ids
    event_ids = _merge_scalar_list(
        existing_event_ids, [event_id] if event_id else [], limit=100
    )
    evidence = _merge_scalar_list(
        provenance.get("evidence_refs"), evidence_refs, limit=50
    )
    provenance["event_ids"] = event_ids
    provenance["evidence_refs"] = evidence
    if is_new_event:
        provenance["last_event_id"] = event_id or provenance.get("last_event_id")
        provenance["last_task_id"] = (
            str(coverage.task_id) if coverage.task_id else provenance.get("last_task_id")
        )
        if (
            event
            and isinstance(event.payload, dict)
            and event.payload.get("agent_run_id")
        ):
            provenance["last_agent_run_id"] = str(event.payload.get("agent_run_id"))
    metadata = dict(coverage.metadata or {})
    if event and isinstance(event.payload, dict):
        provenance_context = event.payload.get("provenance")
        if isinstance(provenance_context, dict):
            provenance["source"] = sanitize_text(
                str(provenance_context.get("source") or provenance.get("source") or ""),
                max_length=120,
            )
        if event.payload.get("task_id"):
            provenance["source_task_id"] = str(event.payload.get("task_id"))[:64]
    coverage, _ = transition_coverage(
        coverage,
        actor=actor,
        updates={
            "provenance": provenance,
            "metadata": metadata,
            "observed_endpoint_ids": _merge_scalar_list(
                coverage.observed_endpoint_ids, observed_endpoint_ids
            ),
            "observed_urls": _merge_scalar_list(
                coverage.observed_urls, observed_urls
            ),
            "observed_ports": _merge_scalar_list(
                coverage.observed_ports, observed_ports
            ),
            "skipped": _merge_scalar_list(
                coverage.skipped, skipped or []
            ),
        },
    )
    return coverage


def link_scope_task(
    coverage: ReconCoverage, task: Task, *, actor=None
) -> ReconCoverage:
    """Attach a kickoff task to its scope coverage and sync its state."""
    coverage, _ = transition_coverage(
        coverage, actor=actor, updates={"task": task}
    )
    return _sync_coverage_from_task(
        coverage, candidate=coverage.candidate, actor=actor
    )


def _latest_run(task: Task):
    return (
        AgentRun.objects.filter(task=task)
        .order_by("-attempt_number", "-created_at")
        .first()
    )


def _tool_outcome(run: AgentRun | None) -> tuple[str, dict]:
    if run is None:
        return "unknown", {}
    output = run.output if isinstance(run.output, dict) else {}
    tool_results = output.get("tool_results")
    if not isinstance(tool_results, list) or not tool_results:
        return "no_tools", {"run_id": str(run.id), "run_status": run.status}
    statuses: dict[str, int] = {}
    for item in tool_results:
        if not isinstance(item, dict):
            continue
        status = str(item.get("status") or "unknown")
        statuses[status] = statuses.get(status, 0) + 1
    succeeded = statuses.get("succeeded", 0)
    failed = statuses.get("failed", 0) + statuses.get("timed_out", 0)
    blocked = statuses.get("blocked", 0)
    total = sum(statuses.values())
    detail = {
        "run_id": str(run.id),
        "run_status": run.status,
        "tool_statuses": statuses,
        "tool_calls": total,
    }
    if succeeded and (failed or blocked):
        return "partial", detail
    if succeeded:
        return "succeeded", detail
    if blocked and not failed:
        return "blocked", detail
    if failed or blocked:
        return "failed", detail
    return "failed", detail


def _ensure_attention_request(
    *, coverage: ReconCoverage, reason: str, details: dict
):
    from apps.approvals import services as approval_services

    if coverage.attention_request_id:
        return coverage.attention_request
    proposed_action = {
        "source": "recon_coverage",
        "coverage_id": str(coverage.id),
        "branch_key": coverage.branch_key,
        "stage": coverage.stage,
        "candidate_id": str(coverage.candidate_id) if coverage.candidate_id else None,
        "target_id": str(coverage.target_id) if coverage.target_id else None,
        "task_id": str(coverage.task_id) if coverage.task_id else None,
        "status": coverage.status,
        "reason": sanitize_text(reason, max_length=500),
    }
    approval = approval_services.request_human_attention(
        engagement=coverage.engagement,
        actor=None,
        task=coverage.task,
        reason=sanitize_text(
            f"Recon coverage branch {coverage.branch_key} requires human attention: "
            f"{reason}",
            max_length=500,
        ),
        rationale=(
            "Recon work is blocked, failed after bounded retries, or exhausted "
            "its executable path; the affected branch is paused and escalated "
            "explicitly instead of silently stalling."
        ),
        proposed_action=proposed_action,
        provenance={
            "source": "recon_coverage",
            "coverage_id": str(coverage.id),
            "branch_key": coverage.branch_key,
            "stage": coverage.stage,
            "task_id": str(coverage.task_id) if coverage.task_id else None,
            "details": sanitize_data(details),
        },
    )
    return approval


def _requeue_failed_recon_task(
    *, coverage: ReconCoverage, task: Task, run: AgentRun | None, reason: str, detail: dict
) -> tuple[ReconCoverage, bool]:
    """Requeue a completed recon task whose tool calls all failed/timed out.

    Tool failures happen inside an otherwise completed agent run, so the generic
    run retry policy never sees them. Bounded recon retries preserve the task
    attempt budget and leave the final escalation to the coverage sync (#59).
    """
    with transaction.atomic():
        locked = Task.objects.select_for_update().get(pk=task.pk)
        if (
            locked.status != Task.Status.COMPLETED
            or locked.attempt_count > locked.max_retries
        ):
            return coverage, False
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
        record_audit_event(
            engagement=coverage.engagement,
            actor=None,
            action=EngagementAuditEvent.Action.TASK_RETRY_SCHEDULED,
            target_type="task",
            target_id=str(locked.id),
            summary=(
                f"Requeued recon task '{locked.title}' after failed tool calls "
                f"(attempt {locked.attempt_count} of {locked.max_retries + 1})."
            ),
            details={
                "task_id": str(locked.id),
                "coverage_id": str(coverage.id),
                "attempt_count": locked.attempt_count,
                "max_retries": locked.max_retries,
                "run_id": str(run.id) if run is not None else None,
                **detail,
            },
            rationale=reason,
        )
        record_event(
            engagement=coverage.engagement,
            event_type="task.retry_scheduled",
            actor=None,
            payload={
                "task_id": str(locked.id),
                "task_title": locked.title,
                "agent_run_id": str(run.id) if run is not None else None,
                "attempt_number": locked.attempt_count,
                "max_retries": locked.max_retries,
                "will_retry": True,
                "reason": reason,
                "coverage_id": str(coverage.id),
                "summary": (
                    f"Requeued recon task '{locked.title}' after failed tool calls "
                    f"(attempt {locked.attempt_count} of {locked.max_retries + 1})."
                ),
            },
            task_id=locked.id,
            agent_run_id=run.id if run is not None else None,
        )
        coverage, _ = transition_coverage(
            coverage,
            status=ReconCoverage.Status.RETRYING,
            reason=(
                f"Tool failures on attempt {locked.attempt_count} of "
                f"{locked.max_retries + 1}; requeued task {locked.id}."
            ),
            actor=None,
            decision_action=OrchestrationDecision.Action.RECON_RETRY_SCHEDULED,
            event_type="recon.coverage.retrying",
            updates={
                "task": locked,
                "retry_count": max(coverage.retry_count, locked.attempt_count),
                "metadata": {
                    **dict(coverage.metadata or {}),
                    **detail,
                    "last_run_id": str(run.id) if run is not None else None,
                    "failed_run_id": str(run.id) if run is not None else None,
                    "attempt_count": locked.attempt_count,
                    "max_retries": locked.max_retries,
                },
            },
        )
        return coverage, True


def _sync_coverage_from_task(
    coverage: ReconCoverage,
    *,
    candidate: ReconCandidate | None = None,
    actor=None,
) -> ReconCoverage:
    task = coverage.task
    if task is None and candidate is not None:
        task = Task.objects.filter(
            engagement=coverage.engagement,
            assigned_agent="recon-agent",
            metadata__candidate_id=str(candidate.id),
        ).first()
        if task is not None:
            coverage, _ = transition_coverage(
                coverage,
                actor=actor,
                updates={"task": task},
            )

    if task is None:
        if candidate is not None:
            if candidate.state == ReconCandidate.State.PENDING_APPROVAL:
                metadata = dict(coverage.metadata or {})
                if candidate.approval_id:
                    metadata["approval_id"] = str(candidate.approval_id)
                coverage, _ = transition_coverage(
                    coverage,
                    status=ReconCoverage.Status.BLOCKED,
                    reason=candidate.reason
                    or "Scope expansion pending human approval.",
                    updates={"metadata": metadata},
                    actor=actor,
                )
            elif candidate.state == ReconCandidate.State.REJECTED:
                coverage, _ = transition_coverage(
                    coverage,
                    status=ReconCoverage.Status.SKIPPED,
                    reason=candidate.reason or "Candidate rejected.",
                    actor=actor,
                )
            elif candidate.state == ReconCandidate.State.EXPANDED:
                coverage, _ = transition_coverage(
                    coverage,
                    status=ReconCoverage.Status.SKIPPED,
                    reason="Expansion marker expanded into bounded candidates.",
                    actor=actor,
                )
            elif coverage.status == ReconCoverage.Status.PENDING:
                pass
        return coverage

    if task.status in (
        Task.Status.WAITING_FOR_APPROVAL,
        Task.Status.WAITING_FOR_INPUT,
    ):
        reason = (
            "Task is waiting for an approval decision."
            if task.status == Task.Status.WAITING_FOR_APPROVAL
            else "Task is waiting for human input."
        )
        pending_approval = (
            task.approval_requests.filter(
                status="PENDING"
            )
            .order_by("-created_at")
            .first()
        )
        waiting_updates = {
            "task": task,
            "retry_count": max(coverage.retry_count, task.attempt_count),
        }
        if pending_approval is not None:
            waiting_updates["attention_request"] = pending_approval
        coverage, _ = transition_coverage(
            coverage,
            status=ReconCoverage.Status.BLOCKED,
            reason=reason,
            actor=actor,
            updates=waiting_updates,
        )
        if (
            coverage.attention_request_id is None
            and coverage.engagement.status == Engagement.Status.ACTIVE
        ):
            approval = _ensure_attention_request(
                coverage=coverage,
                reason=reason,
                details={"task_status": task.status},
            )
            if approval is not None:
                coverage, _ = transition_coverage(
                    coverage,
                    status=ReconCoverage.Status.BLOCKED,
                    reason=reason,
                    actor=actor,
                    decision_action=OrchestrationDecision.Action.RECON_ESCALATED,
                    event_type="recon.coverage.escalated",
                    audit_action=EngagementAuditEvent.Action.RECON_ESCALATED,
                    rationale=(
                        f"Recon branch {coverage.branch_key} is blocked by "
                        "approval/input and was escalated for human attention."
                    ),
                    updates={"attention_request": approval},
                )
        return coverage

    if task.status == Task.Status.CANCELLED:
        coverage, _ = transition_coverage(
            coverage,
            status=ReconCoverage.Status.ABANDONED,
            reason="Recon task was cancelled.",
            actor=actor,
            decision_action=OrchestrationDecision.Action.RUN_CANCELLED,
            updates={
                "task": task,
                "retry_count": max(coverage.retry_count, task.attempt_count),
            },
        )
        return coverage

    if task.status in (
        Task.Status.QUEUED,
        Task.Status.CLAIMED,
        Task.Status.RUNNING,
    ):
        retrying = task.status == Task.Status.QUEUED and task.attempt_count > 0
        status = (
            ReconCoverage.Status.RETRYING
            if retrying
            else ReconCoverage.Status.IN_PROGRESS
        )
        reason = (
            f"Recon task retry {task.attempt_count} of {task.max_retries + 1} queued."
            if retrying
            else f"Recon task is {task.status.lower()} (attempt {task.attempt_count})."
        )
        coverage, _ = transition_coverage(
            coverage,
            status=status,
            reason=reason,
            actor=actor,
            updates={
                "task": task,
                "retry_count": max(coverage.retry_count, task.attempt_count),
            },
        )
        return coverage

    run = _latest_run(task)
    if task.status == Task.Status.FAILED:
        error = run.error_message if run is not None else ""
        reason = sanitize_text(
            error
            or f"Recon task failed after {task.attempt_count} attempt(s).",
            max_length=1000,
        )
        coverage, _ = transition_coverage(
            coverage,
            status=ReconCoverage.Status.FAILED,
            reason=reason,
            actor=actor,
            updates={
                "task": task,
                "retry_count": max(coverage.retry_count, task.attempt_count),
                "metadata": {
                    **dict(coverage.metadata or {}),
                    "failed_run_id": str(run.id) if run is not None else None,
                    "attempt_count": task.attempt_count,
                    "max_retries": task.max_retries,
                },
            },
        )
        if coverage.engagement.status == Engagement.Status.ACTIVE:
            approval = _ensure_attention_request(
                coverage=coverage,
                reason=reason,
                details={
                    "task_status": task.status,
                    "attempt_count": task.attempt_count,
                    "max_retries": task.max_retries,
                    "failed_run_id": str(run.id) if run is not None else None,
                },
            )
            if approval is not None and coverage.attention_request_id != approval.id:
                coverage, changed = transition_coverage(
                    coverage,
                    status=ReconCoverage.Status.FAILED,
                    actor=actor,
                    decision_action=OrchestrationDecision.Action.RECON_ESCALATED,
                    event_type="recon.coverage.escalated",
                    audit_action=EngagementAuditEvent.Action.RECON_ESCALATED,
                    rationale=(
                        f"Recon branch {coverage.branch_key} failed after bounded "
                        "retries and was escalated for human attention."
                    ),
                    updates={
                        "attention_request": approval,
                        "metadata": {
                            **dict(coverage.metadata or {}),
                            "escalated": True,
                            "escalation_reason": reason,
                        },
                    },
                )
                # Ensure an escalated event is recorded even if the status was
                # already FAILED in an earlier sweep.
                if not changed:
                    _record_escalation_event(
                        coverage=coverage,
                        approval=approval,
                        reason=reason,
                        actor=actor,
                    )
        return coverage

    if task.status == Task.Status.COMPLETED:
        outcome, detail = _tool_outcome(run)
        metadata = {
            **dict(coverage.metadata or {}),
            **detail,
            "last_task_status": task.status,
        }
        if outcome == "failed" and task.attempt_count <= task.max_retries:
            reason = "All recon tool calls failed or timed out."
            coverage, requeued = _requeue_failed_recon_task(
                coverage=coverage,
                task=task,
                run=run,
                reason=reason,
                detail=detail,
            )
            if requeued:
                return coverage
        if outcome in ("blocked", "failed"):
            status = (
                ReconCoverage.Status.BLOCKED
                if outcome == "blocked"
                else ReconCoverage.Status.FAILED
            )
            if outcome == "blocked":
                reason = "All recon tool calls were blocked by scope/policy."
            elif task.attempt_count > task.max_retries:
                reason = (
                    "All recon tool calls failed or timed out after "
                    f"{task.attempt_count} attempt(s)."
                )
            else:
                reason = "All recon tool calls failed or timed out."
            coverage, _ = transition_coverage(
                coverage,
                status=status,
                reason=reason,
                actor=actor,
                updates={
                    "task": task,
                    "metadata": metadata,
                    "retry_count": max(coverage.retry_count, task.attempt_count),
                },
            )
            if coverage.engagement.status == Engagement.Status.ACTIVE:
                approval = _ensure_attention_request(
                    coverage=coverage,
                    reason=reason,
                    details={"task_status": task.status, **detail},
                )
                if (
                    approval is not None
                    and coverage.attention_request_id != approval.id
                ):
                    coverage, changed = transition_coverage(
                        coverage,
                        status=status,
                        actor=actor,
                        decision_action=OrchestrationDecision.Action.RECON_ESCALATED,
                        event_type="recon.coverage.escalated",
                        audit_action=EngagementAuditEvent.Action.RECON_ESCALATED,
                        rationale=(
                            f"Recon branch {coverage.branch_key} completed with "
                            f"{outcome} tool calls and was escalated."
                        ),
                        updates={
                            "attention_request": approval,
                            "metadata": {
                                **metadata,
                                "escalated": True,
                                "escalation_reason": reason,
                            },
                        },
                    )
                    if not changed:
                        _record_escalation_event(
                            coverage=coverage,
                            approval=approval,
                            reason=reason,
                            actor=actor,
                        )
            return coverage
        if outcome == "partial":
            reason = (
                "Recon task completed with partial tool results; "
                "some tool calls failed or were blocked."
            )
            coverage, _ = transition_coverage(
                coverage,
                status=ReconCoverage.Status.PARTIAL,
                reason=reason,
                actor=actor,
                updates={
                    "task": task,
                    "metadata": metadata,
                    "retry_count": max(coverage.retry_count, task.attempt_count),
                },
            )
            if (
                coverage.engagement.status == Engagement.Status.ACTIVE
                and coverage.attention_request_id is None
            ):
                approval = _ensure_attention_request(
                    coverage=coverage,
                    reason=reason,
                    details={"task_status": task.status, **detail},
                )
                if approval is not None:
                    transition_coverage(
                        coverage,
                        status=ReconCoverage.Status.PARTIAL,
                        actor=actor,
                        decision_action=OrchestrationDecision.Action.RECON_ESCALATED,
                        event_type="recon.coverage.escalated",
                        audit_action=EngagementAuditEvent.Action.RECON_ESCALATED,
                        rationale=(
                            f"Recon branch {coverage.branch_key} completed with "
                            "partial tool results and was escalated for human attention."
                        ),
                        updates={"attention_request": approval},
                    )
            return coverage
        coverage, _ = transition_coverage(
            coverage,
            status=ReconCoverage.Status.COVERED,
            reason=(
                "Recon task completed."
                if outcome == "no_tools"
                else "Recon task completed with successful tool execution."
            ),
            actor=actor,
            updates={
                "task": task,
                "metadata": metadata,
                "retry_count": max(coverage.retry_count, task.attempt_count),
            },
        )
        return coverage
    return coverage


def _record_escalation_event(*, coverage, approval, reason: str, actor=None) -> None:
    """Record a durable escalation event/decision once for an existing approval."""
    digest = hashlib.sha256(
        f"{coverage.branch_key}:{approval.id}".encode()
    ).hexdigest()[:16]
    key = _decision_key("recon-escalated", coverage.engagement_id, digest)
    _decision, created = OrchestrationDecision.objects.get_or_create(
        idempotency_key=key,
        defaults={
            "engagement": coverage.engagement,
            "action": OrchestrationDecision.Action.RECON_ESCALATED,
            "rationale": sanitize_text(
                f"Recon coverage branch {coverage.branch_key} escalated: {reason}",
                max_length=2000,
            ),
            "details": sanitize_data(
                {
                    "coverage_id": str(coverage.id),
                    "branch_key": coverage.branch_key,
                    "approval_id": str(approval.id),
                    "reason": reason,
                }
            ),
            "task": coverage.task,
        },
    )
    if created:
        record_audit_event(
            engagement=coverage.engagement,
            actor=actor,
            action=EngagementAuditEvent.Action.RECON_ESCALATED,
            target_type="recon_coverage",
            target_id=str(coverage.id),
            summary=(
                f"Escalated recon branch {coverage.branch_key} for human attention."
            ),
            details={
                "coverage": coverage_snapshot(coverage),
                "approval_id": str(approval.id),
            },
            rationale=reason,
        )
        record_event(
            engagement=coverage.engagement,
            event_type="recon.coverage.escalated",
            actor=actor,
            payload={
                "coverage": coverage_snapshot(coverage),
                "approval_id": str(approval.id),
                "reason": reason,
                "summary": (
                    f"Escalated recon branch {coverage.branch_key} for human attention."
                ),
            },
            task_id=coverage.task_id,
        )


def sync_recon_coverage(
    *, engagement: Engagement, limit: int = 500, actor=None
) -> dict:
    """Reconcile all recon coverage rows with durable task/run state (#59)."""
    candidates = list(
        ReconCandidate.objects.filter(engagement=engagement)
        .select_related("approval")
        .order_by("first_seen_at", "id")[:limit]
    )
    for candidate in candidates:
        ensure_scope_coverage(candidate=candidate, actor=actor)

    coverages = list(
        ReconCoverage.objects.filter(engagement=engagement)
        .select_related("task", "candidate", "target", "attention_request")
        .order_by("created_at", "id")[:limit]
    )
    changed_ids: list[str] = []
    blocked_ids: list[str] = []
    for coverage in coverages:
        before_status = coverage.status
        coverage = _sync_coverage_from_task(
            coverage,
            candidate=coverage.candidate,
            actor=actor,
        )
        if coverage.status != before_status:
            changed_ids.append(str(coverage.id))
        if coverage.status in BLOCKING_STATUSES:
            blocked_ids.append(str(coverage.id))
    return {
        "checked": len(coverages),
        "changed_ids": sorted(set(changed_ids)),
        "blocked_ids": sorted(set(blocked_ids)),
    }


def recon_coverage_summary(engagement: Engagement) -> dict:
    """Operator-visible recon coverage state, including explicit blockers."""
    records = list(
        ReconCoverage.objects.filter(engagement=engagement)
        .select_related("candidate", "target", "task", "attention_request")
        .order_by("created_at", "id")
    )
    counts: dict[str, int] = {}
    stage_counts: dict[str, int] = {}
    for record in records:
        counts[record.status] = counts.get(record.status, 0) + 1
        stage_counts[record.stage] = stage_counts.get(record.stage, 0) + 1
    unresolved = [
        record for record in records if record.status in UNRESOLVED_STATUSES
    ]
    blocked = [
        record for record in records if record.status in BLOCKING_STATUSES
    ]
    skipped = [
        record for record in records if record.status == ReconCoverage.Status.SKIPPED
    ]
    covered = [
        record for record in records if record.status == ReconCoverage.Status.COVERED
    ]
    return {
        "engagement": engagement.slug,
        "complete": not unresolved,
        "total": len(records),
        "counts": dict(sorted(counts.items())),
        "stage_counts": dict(sorted(stage_counts.items())),
        "covered": len(covered),
        "skipped": len(skipped),
        "unresolved": [coverage_snapshot(item) for item in unresolved],
        "blocked": [coverage_snapshot(item) for item in blocked],
        "records": [coverage_snapshot(item) for item in records],
    }


def recon_is_complete(engagement: Engagement) -> bool:
    """True only when every required coverage branch is covered or skipped."""
    return recon_coverage_summary(engagement)["complete"]
