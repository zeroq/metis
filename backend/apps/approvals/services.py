"""Action-bound approval lifecycle, waiting/resume, and audit services."""

import hashlib
import json
import uuid
from datetime import timedelta

from apps.accounts.permissions import can_approve_actions
from apps.agents import services as agent_services
from apps.agents.models import AgentMessage, AgentRun
from apps.engagements.audit import record_audit_event
from apps.engagements.autonomy import autonomy_policy
from apps.engagements.models import EngagementAuditEvent
from apps.events.services import record_event
from apps.tasks.models import Task
from apps.tasks.services import task_snapshot
from django.conf import settings
from django.db import transaction
from django.utils import timezone
from rest_framework.exceptions import PermissionDenied, ValidationError

from .models import ApprovalDecision, ApprovalRequest


class ApprovalError(Exception):
    """Raised when an approval token cannot authorize a concrete action."""


def canonical_tool_action(
    *,
    tool_id: str,
    targets: list[str] | None = None,
    args: list[str] | None = None,
    mcp_tool_name: str | None = None,
    mcp_arguments: dict | None = None,
) -> dict:
    return {
        "tool_id": str(tool_id or ""),
        "targets": list(targets or []),
        "args": list(args or []),
        "mcp_tool_name": str(mcp_tool_name or ""),
        "mcp_arguments": dict(mcp_arguments or {}),
    }


def canonical_scope_action(
    *,
    scope_change: dict,
    candidate: str = "",
) -> dict:
    return {
        "action_type": ApprovalRequest.ActionType.SCOPE_CHANGE,
        "scope_change": dict(scope_change or {}),
        "candidate": str(candidate or ""),
    }


def canonical_recon_expansion_action(
    *,
    target_kind: str,
    pattern: str,
    requested_count: int,
    limit: int,
    hard_limit: int,
) -> dict:
    return {
        "action_type": ApprovalRequest.ActionType.RECON_EXPANSION,
        "target_kind": str(target_kind or ""),
        "pattern": str(pattern or ""),
        "requested_count": int(requested_count or 0),
        "limit": int(limit or 0),
        "hard_limit": int(hard_limit or 0),
    }


def canonical_report_action(*, report_id: str) -> dict:
    return {
        "action_type": ApprovalRequest.ActionType.REPORT_RELEASE,
        "report_id": str(report_id or ""),
    }


def canonical_report_export_override_action(*, report_id: str) -> dict:
    return {
        "action_type": ApprovalRequest.ActionType.REPORT_EXPORT_OVERRIDE,
        "report_id": str(report_id or ""),
    }


def canonical_evidence_purge_action(
    *, artifact_id: str, artifact_sha256: str
) -> dict:
    return {
        "action_type": ApprovalRequest.ActionType.EVIDENCE_PURGE,
        "artifact_id": str(artifact_id or ""),
        "artifact_sha256": str(artifact_sha256 or ""),
    }


def canonical_attention_action(
    *, reason: str, proposed_action: dict | None = None
) -> dict:
    return {
        "action_type": ApprovalRequest.ActionType.HUMAN_ATTENTION,
        "reason": str(reason or ""),
        "proposed_action": dict(proposed_action or {}),
    }


def action_fingerprint(action: dict) -> str:
    payload = json.dumps(action, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _safe_object(value, field: str) -> dict:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ValidationError({field: "Must be a JSON object."})
    return value


def _validate_links(*, engagement, task, agent_run) -> None:
    if task is not None and task.engagement_id != engagement.id:
        raise ValidationError({"task_id": "Task must belong to this engagement."})
    if agent_run is not None and agent_run.engagement_id != engagement.id:
        raise ValidationError({"agent_run_id": "Agent run must belong to this engagement."})
    if (
        task is not None
        and agent_run is not None
        and agent_run.task_id is not None
        and agent_run.task_id != task.id
    ):
        raise ValidationError({"agent_run_id": "Agent run does not match the task."})


def _approval_snapshot(request: ApprovalRequest) -> dict:
    decision = getattr(request, "decision", None) if hasattr(request, "decision") else None
    return {
        "id": str(request.id),
        "status": request.status,
        "action_type": request.action_type,
        "tool_id": request.tool_id,
        "tool_version": request.tool_version,
        "targets": request.targets,
        "action": request.action,
        "action_fingerprint": request.action_fingerprint,
        "rationale": request.rationale,
        "expected_impact": request.expected_impact,
        "constraints": request.constraints,
        "task_id": str(request.task_id) if request.task_id else None,
        "agent_run_id": str(request.agent_run_id) if request.agent_run_id else None,
        "requested_by": request.requested_by_name,
        "expires_at": request.expires_at.isoformat() if request.expires_at else None,
        "decided_at": request.decided_at.isoformat() if request.decided_at else None,
        "decision": (
            {
                "decision": decision.decision,
                "actor": decision.actor_name,
                "rationale": decision.rationale,
                "constraints": decision.constraints,
                "created_at": decision.created_at.isoformat(),
            }
            if decision is not None
            else None
        ),
    }


def _transition_waiting_task(
    *,
    task: Task,
    new_status: str,
    actor,
    summary: str,
    rationale: str,
    correlation_id: str,
    extra: dict | None = None,
) -> None:
    before_status = task.status
    if before_status == new_status:
        return
    before = task_snapshot(task)
    task.status = new_status
    if new_status in (Task.Status.CANCELLED, Task.Status.WAITING_FOR_APPROVAL):
        task.lease_expires_at = None
    if new_status == Task.Status.CANCELLED:
        task.claimed_by = ""
    update_fields = ["status", "updated_at"]
    if new_status in (Task.Status.CANCELLED, Task.Status.WAITING_FOR_APPROVAL):
        update_fields.append("lease_expires_at")
    if new_status == Task.Status.CANCELLED:
        update_fields.append("claimed_by")
    task.save(update_fields=update_fields)
    after = task_snapshot(task)
    details = {
        "task_id": str(task.id),
        "before": before,
        "after": after,
        "changed_fields": ["status"],
        **(extra or {}),
    }
    record_audit_event(
        engagement=task.engagement,
        actor=actor,
        action=EngagementAuditEvent.Action.TASK_STATUS_CHANGED,
        target_type="task",
        target_id=str(task.id),
        summary=summary,
        details=details,
        rationale=rationale,
        correlation_id=correlation_id,
    )
    record_event(
        engagement=task.engagement,
        event_type="task.status_changed",
        actor=actor,
        payload={**details, "summary": summary},
        correlation_id=correlation_id,
        task_id=task.id,
    )


def create_approval_request(
    *,
    engagement,
    actor,
    data: dict,
    task=None,
    agent_run=None,
    dedupe: bool = False,
) -> ApprovalRequest:
    _validate_links(engagement=engagement, task=task, agent_run=agent_run)
    rationale = (data.get("rationale") or "").strip()
    if not rationale:
        raise ValidationError({"rationale": "A rationale is required for approval."})
    action_type = data.get("action_type") or ApprovalRequest.ActionType.TOOL_EXECUTION
    if action_type not in ApprovalRequest.ActionType.values:
        raise ValidationError({"action_type": "Unsupported approval action type."})

    tool_id = ""
    tool_version = (data.get("tool_version") or "")[:32]
    targets = data.get("targets") or []
    args = data.get("args") or []
    scope_change = {}
    candidate = ""
    report_id = ""

    if action_type == ApprovalRequest.ActionType.TOOL_EXECUTION:
        tool_id = (data.get("tool_id") or "").strip()[:64]
        if not tool_id:
            raise ValidationError({"tool_id": "A tool ID is required."})
        if not isinstance(targets, list) or any(
            not isinstance(item, str) for item in targets
        ):
            raise ValidationError({"targets": "Targets must be a list of strings."})
        if not isinstance(args, list) or any(not isinstance(item, str) for item in args):
            raise ValidationError({"args": "Arguments must be a list of strings."})
        mcp_arguments = _safe_object(data.get("mcp_arguments"), "mcp_arguments")
        mcp_tool_name = (data.get("mcp_tool_name") or "").strip()[:128]
        action = canonical_tool_action(
            tool_id=tool_id,
            targets=targets,
            args=args,
            mcp_tool_name=mcp_tool_name,
            mcp_arguments=mcp_arguments,
        )
    elif action_type == ApprovalRequest.ActionType.SCOPE_CHANGE:
        from apps.engagements.models import ScopeRule
        from apps.engagements.validators import validate_scope_pattern

        raw_scope = _safe_object(data.get("scope_change"), "scope_change")
        rule_type = raw_scope.get("rule_type") or ScopeRule.RuleType.ALLOW
        if rule_type != ScopeRule.RuleType.ALLOW:
            raise ValidationError(
                {"scope_change": "Only explicit ALLOW scope expansions may be gated."}
            )
        target_kind = raw_scope.get("target_kind")
        if target_kind not in ScopeRule.TargetKind.values:
            raise ValidationError(
                {"scope_change": "A valid target_kind is required."}
            )
        pattern = validate_scope_pattern(target_kind, raw_scope.get("pattern"))
        scope_change = {
            "rule_type": ScopeRule.RuleType.ALLOW,
            "target_kind": target_kind,
            "pattern": pattern,
            "notes": str(raw_scope.get("notes") or "")[:1000],
        }
        candidate = str(data.get("candidate") or "").strip()[:500]
        tool_id = (data.get("tool_id") or "scope-change").strip()[:64]
        targets = [pattern]
        action = canonical_scope_action(
            scope_change=scope_change, candidate=candidate
        )
    elif action_type == ApprovalRequest.ActionType.RECON_EXPANSION:
        from apps.engagements.models import ScopeRule
        from apps.engagements.validators import validate_scope_pattern

        target_kind = data.get("target_kind")
        if target_kind not in (
            ScopeRule.TargetKind.CIDR,
            ScopeRule.TargetKind.DOMAIN,
        ):
            raise ValidationError(
                {"target_kind": "Recon expansion requires CIDR or DOMAIN."}
            )
        pattern = validate_scope_pattern(target_kind, data.get("pattern"))
        if target_kind == ScopeRule.TargetKind.DOMAIN and not pattern.startswith("*."):
            raise ValidationError(
                {"pattern": "Recon expansion gate applies only to wildcard domains."}
            )
        requested_count = data.get("requested_count")
        limit = data.get("limit")
        hard_limit = data.get("hard_limit")
        for name, value in (
            ("requested_count", requested_count),
            ("limit", limit),
            ("hard_limit", hard_limit),
        ):
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise ValidationError(
                    {name: "Must be a non-negative integer."}
                )
        if requested_count <= limit or requested_count > hard_limit:
            raise ValidationError(
                {"requested_count": "Expansion must be above the limit and within the hard limit."}
            )
        action = canonical_recon_expansion_action(
            target_kind=target_kind,
            pattern=pattern,
            requested_count=requested_count,
            limit=limit,
            hard_limit=hard_limit,
        )
        tool_id = (data.get("tool_id") or "recon-expansion").strip()[:64]
        targets = [pattern]
    elif action_type == ApprovalRequest.ActionType.REPORT_RELEASE:
        report_id = str(data.get("report_id") or "").strip()
        if not report_id:
            raise ValidationError({"report_id": "A report ID is required."})
        tool_id = (data.get("tool_id") or "report-release").strip()[:64]
        targets = []
        action = canonical_report_action(report_id=report_id)
    elif action_type == ApprovalRequest.ActionType.REPORT_EXPORT_OVERRIDE:
        report_id = str(data.get("report_id") or "").strip()
        if not report_id:
            raise ValidationError({"report_id": "A report ID is required."})
        tool_id = (data.get("tool_id") or "report-export-override").strip()[:64]
        targets = []
        action = canonical_report_export_override_action(report_id=report_id)
    elif action_type == ApprovalRequest.ActionType.EVIDENCE_PURGE:
        artifact_id = str(data.get("artifact_id") or "").strip()
        artifact_sha256 = str(data.get("artifact_sha256") or "").strip()
        if not artifact_id or not artifact_sha256:
            raise ValidationError(
                {"artifact_id": "artifact_id and artifact_sha256 are required."}
            )
        tool_id = (data.get("tool_id") or "evidence-purge").strip()[:64]
        targets = []
        action = canonical_evidence_purge_action(
            artifact_id=artifact_id, artifact_sha256=artifact_sha256
        )
    else:  # HUMAN_ATTENTION
        reason = str(data.get("reason") or data.get("rationale") or "").strip()
        if not reason:
            raise ValidationError({"reason": "A reason is required."})
        proposed = _safe_object(data.get("proposed_action"), "proposed_action")
        tool_id = (data.get("tool_id") or "human-attention").strip()[:64]
        targets = []
        action = canonical_attention_action(
            reason=reason, proposed_action=proposed
        )

    fingerprint = action_fingerprint(action)
    if dedupe:
        existing = (
            ApprovalRequest.objects.filter(
                engagement=engagement,
                action_type=action_type,
                action_fingerprint=fingerprint,
                status=ApprovalRequest.Status.PENDING,
            )
            .order_by("-created_at")
            .first()
        )
        if existing is not None:
            return existing

    now = timezone.now()
    expires_at = data.get("expires_at")
    if expires_at is None:
        policy = autonomy_policy(engagement)
        key = (
            "attention_ttl_seconds"
            if action_type == ApprovalRequest.ActionType.HUMAN_ATTENTION
            else "approval_ttl_seconds"
        )
        default_ttl = policy.get(key)
        try:
            ttl = float(
                default_ttl
                or getattr(settings, "METIS_APPROVAL_TTL_SECONDS", 86400)
            )
        except (TypeError, ValueError):
            ttl = float(getattr(settings, "METIS_APPROVAL_TTL_SECONDS", 86400))
        expires_at = now + timedelta(seconds=ttl)
    if expires_at <= now:
        raise ValidationError({"expires_at": "Approval expiry must be in the future."})
    constraints = _safe_object(data.get("constraints"), "constraints")
    provenance = _safe_object(data.get("provenance"), "provenance")
    requested_name = (
        (data.get("requested_by_name") or "")
        or (actor.get_username() if getattr(actor, "is_authenticated", False) else "")
        or (agent_run.agent_id if agent_run is not None else "")
        or "system"
    )[:160]
    correlation_id = str(uuid.uuid4())
    request = ApprovalRequest(
        id=uuid.uuid4(),
        engagement=engagement,
        status=ApprovalRequest.Status.PENDING,
        action_type=action_type,
        tool_id=tool_id,
        tool_version=tool_version,
        targets=targets,
        action=action,
        action_fingerprint=fingerprint,
        rationale=rationale,
        expected_impact=(data.get("expected_impact") or "").strip(),
        constraints=constraints,
        task=task,
        agent_run=agent_run,
        requested_by=actor if getattr(actor, "is_authenticated", False) else None,
        requested_by_name=requested_name,
        provenance=provenance,
        expires_at=expires_at,
    )
    with transaction.atomic():
        request.save()
        request = ApprovalRequest.objects.select_related(
            "engagement", "task", "agent_run", "requested_by"
        ).get(pk=request.pk)
        details = _approval_snapshot(request)
        if action_type == ApprovalRequest.ActionType.TOOL_EXECUTION:
            summary = (
                f"Requested approval for tool '{tool_id}' "
                f"on {len(targets)} target(s)."
            )
            action_label = f"{tool_id} on {', '.join(targets) or '(no targets)'}"
        elif action_type == ApprovalRequest.ActionType.SCOPE_CHANGE:
            summary = (
                "Requested approval to expand engagement scope to "
                f"{scope_change.get('target_kind')}: {scope_change.get('pattern')}."
            )
            action_label = f"scope expansion {scope_change.get('pattern')}"
        elif action_type == ApprovalRequest.ActionType.RECON_EXPANSION:
            summary = (
                "Requested approval for bounded recon expansion of "
                f"{action.get('target_kind')}: {action.get('pattern')} "
                f"({action.get('requested_count')} candidates)."
            )
            action_label = f"recon expansion {action.get('pattern')}"
        elif action_type == ApprovalRequest.ActionType.REPORT_RELEASE:
            summary = f"Requested sign-off to release report {report_id}."
            action_label = f"report release {report_id}"
        elif action_type == ApprovalRequest.ActionType.REPORT_EXPORT_OVERRIDE:
            summary = (
                f"Requested restricted-evidence export override for report {report_id}."
            )
            action_label = f"report export override {report_id}"
        elif action_type == ApprovalRequest.ActionType.EVIDENCE_PURGE:
            summary = (
                f"Requested approval to purge evidence {action.get('artifact_id')}."
            )
            action_label = f"evidence purge {action.get('artifact_id')}"
        else:
            summary = "Requested human attention for blocked or ambiguous work."
            action_label = action.get("reason") or "human attention"
        record_audit_event(
            engagement=engagement,
            actor=actor,
            action=EngagementAuditEvent.Action.APPROVAL_REQUESTED,
            target_type="approval",
            target_id=str(request.id),
            summary=summary,
            details={"approval": details},
            rationale=rationale,
            correlation_id=correlation_id,
        )
        record_event(
            engagement=engagement,
            event_type="approval.requested",
            actor=actor,
            payload={
                **details,
                "approval_id": str(request.id),
                "gate_type": action_type,
                "summary": summary,
            },
            correlation_id=correlation_id,
            task_id=request.task_id,
            agent_run_id=request.agent_run_id,
        )
        if task is not None and task.status == Task.Status.RUNNING:
            _transition_waiting_task(
                task=task,
                new_status=Task.Status.WAITING_FOR_APPROVAL,
                actor=actor,
                summary=f"Task '{task.title}' is waiting for approval {request.id}.",
                rationale=rationale,
                correlation_id=correlation_id,
                extra={
                    "approval_request_id": str(request.id),
                    "gate_type": action_type,
                },
            )
        if agent_run is not None and agent_run.status == AgentRun.Status.RUNNING:
            agent_run.status = AgentRun.Status.WAITING_FOR_APPROVAL
            agent_run.lease_expires_at = None
            agent_run.save(
                update_fields=["status", "lease_expires_at", "updated_at"]
            )
        agent_services.record_agent_message(
            engagement=engagement,
            message_type=AgentMessage.MessageType.APPROVAL_REQUEST,
            payload={
                "action": action_label,
                "action_type": action_type,
                "rationale": rationale,
                "approval_id": str(request.id),
                "tool_id": tool_id,
                "targets": targets,
            },
            task=task,
            agent_run=agent_run,
            sender_type=(
                AgentMessage.SenderType.AGENT
                if agent_run is not None
                else AgentMessage.SenderType.HUMAN
                if getattr(actor, "is_authenticated", False)
                else AgentMessage.SenderType.SYSTEM
            ),
            sender_actor=actor,
            sender_name=requested_name,
            recipient_type=AgentMessage.RecipientType.HUMAN,
            correlation_id=correlation_id,
        )
    return request


def create_recon_expansion_gate(
    *,
    engagement,
    actor=None,
    target_kind: str,
    pattern: str,
    requested_count: int,
    limit: int,
    hard_limit: int,
    rationale: str,
    expected_impact: str = "",
    task=None,
    agent_run=None,
    provenance: dict | None = None,
) -> ApprovalRequest:
    return create_approval_request(
        engagement=engagement,
        actor=actor,
        data={
            "action_type": ApprovalRequest.ActionType.RECON_EXPANSION,
            "target_kind": target_kind,
            "pattern": pattern,
            "requested_count": requested_count,
            "limit": limit,
            "hard_limit": hard_limit,
            "rationale": rationale,
            "expected_impact": expected_impact,
            "provenance": provenance or {},
        },
        task=task,
        agent_run=agent_run,
        dedupe=True,
    )


def create_scope_change_gate(
    *,
    engagement,
    actor,
    scope_change: dict,
    candidate: str,
    rationale: str,
    expected_impact: str = "",
    task=None,
    agent_run=None,
    provenance: dict | None = None,
) -> ApprovalRequest:
    return create_approval_request(
        engagement=engagement,
        actor=actor,
        data={
            "action_type": ApprovalRequest.ActionType.SCOPE_CHANGE,
            "scope_change": scope_change,
            "candidate": candidate,
            "rationale": rationale,
            "expected_impact": expected_impact,
            "provenance": provenance or {},
        },
        task=task,
        agent_run=agent_run,
        dedupe=True,
    )


def ensure_report_release_approval(*, engagement, report, actor) -> ApprovalRequest:
    """Return the action-bound report release approval, creating one if needed."""
    action = canonical_report_action(report_id=str(report.id))
    fingerprint = action_fingerprint(action)
    existing = (
        ApprovalRequest.objects.filter(
            engagement=engagement,
            action_type=ApprovalRequest.ActionType.REPORT_RELEASE,
            action_fingerprint=fingerprint,
            status=ApprovalRequest.Status.APPROVED,
            expires_at__gt=timezone.now(),
        )
        .order_by("-created_at")
        .first()
    )
    if existing is not None:
        return existing
    pending = (
        ApprovalRequest.objects.filter(
            engagement=engagement,
            action_type=ApprovalRequest.ActionType.REPORT_RELEASE,
            action_fingerprint=fingerprint,
            status=ApprovalRequest.Status.PENDING,
            expires_at__gt=timezone.now(),
        )
        .order_by("-created_at")
        .first()
    )
    if pending is not None:
        return pending
    return create_approval_request(
        engagement=engagement,
        actor=actor,
        data={
            "action_type": ApprovalRequest.ActionType.REPORT_RELEASE,
            "report_id": str(report.id),
            "rationale": (
                f"Report '{report.title or report.id}' requires explicit human "
                "sign-off before release under the engagement autonomy policy."
            ),
            "expected_impact": "Releases the generated report artifact for export.",
            "provenance": {
                "report_id": str(report.id),
                "git_commit_hash": report.git_commit_hash,
                "sha256": report.sha256,
            },
        },
    )


def ensure_report_export_override_approval(
    *, engagement, report, actor, rationale: str = ""
) -> ApprovalRequest:
    action = canonical_report_export_override_action(report_id=str(report.id))
    fingerprint = action_fingerprint(action)
    existing = (
        ApprovalRequest.objects.filter(
            engagement=engagement,
            action_type=ApprovalRequest.ActionType.REPORT_EXPORT_OVERRIDE,
            action_fingerprint=fingerprint,
            status=ApprovalRequest.Status.APPROVED,
            expires_at__gt=timezone.now(),
        )
        .order_by("-created_at")
        .first()
    )
    if existing is not None:
        return existing
    pending = (
        ApprovalRequest.objects.filter(
            engagement=engagement,
            action_type=ApprovalRequest.ActionType.REPORT_EXPORT_OVERRIDE,
            action_fingerprint=fingerprint,
            status=ApprovalRequest.Status.PENDING,
            expires_at__gt=timezone.now(),
        )
        .order_by("-created_at")
        .first()
    )
    if pending is not None:
        return pending
    return create_approval_request(
        engagement=engagement,
        actor=actor,
        data={
            "action_type": ApprovalRequest.ActionType.REPORT_EXPORT_OVERRIDE,
            "report_id": str(report.id),
            "rationale": (
                rationale
                or f"Report '{report.title or report.id}' contains restricted or unredacted evidence and requires explicit override approval to export."
            ),
            "expected_impact": "Allows export of a report containing restricted or unredacted evidence.",
            "provenance": {
                "report_id": str(report.id),
                "source_hash": report.source_hash,
                "git_commit_hash": report.git_commit_hash,
            },
        },
    )


def ensure_evidence_purge_approval(
    *, engagement, artifact, actor, rationale: str = ""
) -> ApprovalRequest:
    action = canonical_evidence_purge_action(
        artifact_id=str(artifact.id), artifact_sha256=artifact.sha256
    )
    fingerprint = action_fingerprint(action)
    existing = (
        ApprovalRequest.objects.filter(
            engagement=engagement,
            action_type=ApprovalRequest.ActionType.EVIDENCE_PURGE,
            action_fingerprint=fingerprint,
            status=ApprovalRequest.Status.APPROVED,
            expires_at__gt=timezone.now(),
        )
        .order_by("-created_at")
        .first()
    )
    if existing is not None:
        return existing
    pending = (
        ApprovalRequest.objects.filter(
            engagement=engagement,
            action_type=ApprovalRequest.ActionType.EVIDENCE_PURGE,
            action_fingerprint=fingerprint,
            status=ApprovalRequest.Status.PENDING,
            expires_at__gt=timezone.now(),
        )
        .order_by("-created_at")
        .first()
    )
    if pending is not None:
        return pending
    return create_approval_request(
        engagement=engagement,
        actor=actor,
        data={
            "action_type": ApprovalRequest.ActionType.EVIDENCE_PURGE,
            "artifact_id": str(artifact.id),
            "artifact_sha256": artifact.sha256,
            "rationale": rationale
            or f"Purge evidence {artifact.id} after integrity verification.",
            "expected_impact": "Permanently removes evidence bytes from the evidence store; metadata tombstone remains.",
            "provenance": {
                "artifact_id": str(artifact.id),
                "artifact_sha256": artifact.sha256,
                "classification": artifact.classification,
            },
        },
    )


def request_human_attention(
    *,
    engagement,
    actor=None,
    task=None,
    agent_run=None,
    reason: str,
    rationale: str = "",
    proposed_action: dict | None = None,
    provenance: dict | None = None,
) -> ApprovalRequest:
    return create_approval_request(
        engagement=engagement,
        actor=actor,
        data={
            "action_type": ApprovalRequest.ActionType.HUMAN_ATTENTION,
            "reason": reason,
            "rationale": rationale or reason,
            "expected_impact": (
                "No further work proceeds on the affected branch until a "
                "human decides how to continue."
            ),
            "proposed_action": proposed_action or {},
            "provenance": provenance or {},
        },
        task=task,
        agent_run=agent_run,
        dedupe=True,
    )


def decide_approval_request(
    *,
    approval_request: ApprovalRequest,
    actor,
    decision: str,
    rationale: str = "",
    constraints: dict | None = None,
) -> ApprovalRequest:
    if not can_approve_actions(actor, approval_request.engagement):
        raise PermissionDenied(
            "Only engagement leads and authorized approvers may decide approvals."
        )
    if decision not in ApprovalDecision.Decision.values:
        raise ValidationError({"decision": "Decision must be APPROVED or DENIED."})
    if constraints is None:
        constraints = {}
    if not isinstance(constraints, dict):
        raise ValidationError({"constraints": "Constraints must be a JSON object."})
    rationale_text = (rationale or "").strip()
    now = timezone.now()
    correlation_id = str(uuid.uuid4())
    expired_in_transaction = False

    with transaction.atomic():
        request = (
            ApprovalRequest.objects.select_for_update()
            .select_related("engagement", "task", "agent_run")
            .get(pk=approval_request.pk)
        )
        if request.status != ApprovalRequest.Status.PENDING:
            raise ValidationError(
                {"status": f"Approval request is already {request.status}."}
            )
        if request.expires_at <= now:
            request.status = ApprovalRequest.Status.EXPIRED
            request.decided_at = now
            request.save(update_fields=["status", "decided_at", "updated_at"])
            record_audit_event(
                engagement=request.engagement,
                actor=actor,
                action=EngagementAuditEvent.Action.APPROVAL_EXPIRED,
                target_type="approval",
                target_id=str(request.id),
                summary=f"Approval request {request.id} expired before a decision.",
                details={"approval": _approval_snapshot(request)},
                correlation_id=correlation_id,
            )
            expired_in_transaction = True
        else:
            request.status = decision
            request.decided_at = now
            request.constraints = constraints
            request.save(
                update_fields=["status", "decided_at", "constraints", "updated_at"]
            )
            decision_row = ApprovalDecision.objects.create(
                approval_request=request,
                decision=decision,
                actor=actor if getattr(actor, "is_authenticated", False) else None,
                actor_name=(
                    actor.get_username()
                    if getattr(actor, "is_authenticated", False)
                    else "system"
                ),
                rationale=rationale_text,
                constraints=constraints,
            )
            summary = f"{decision.title()} approval request for tool '{request.tool_id}'."
            details = {
                "approval": {
                    **_approval_snapshot(request),
                    "decision": {
                        "id": str(decision_row.id),
                        "decision": decision_row.decision,
                        "actor": decision_row.actor_name,
                        "rationale": decision_row.rationale,
                        "constraints": decision_row.constraints,
                        "created_at": decision_row.created_at.isoformat(),
                    },
                }
            }
            record_audit_event(
                engagement=request.engagement,
                actor=actor,
                action=EngagementAuditEvent.Action.APPROVAL_DECIDED,
                target_type="approval",
                target_id=str(request.id),
                summary=summary,
                details=details,
                rationale=rationale_text,
                correlation_id=correlation_id,
            )
            record_event(
                engagement=request.engagement,
                event_type="approval.decided",
                actor=actor,
                payload={
                    "approval_id": str(request.id),
                    "action_type": request.action_type,
                    "status": request.status,
                    "decision": decision,
                    "rationale": rationale_text,
                    "constraints": constraints,
                    "summary": summary,
                },
                correlation_id=correlation_id,
                task_id=request.task_id,
                agent_run_id=request.agent_run_id,
            )

            task = request.task
            run = request.agent_run
            engagement_stopped = (
                request.engagement.execution_stopped_at is not None
            )
            if (
                task is not None
                and task.status == Task.Status.WAITING_FOR_APPROVAL
                and not (
                    decision == ApprovalDecision.Decision.APPROVED
                    and engagement_stopped
                )
            ):
                next_task_status = (
                    Task.Status.RUNNING
                    if decision == ApprovalDecision.Decision.APPROVED
                    else Task.Status.CANCELLED
                )
                _transition_waiting_task(
                    task=task,
                    new_status=next_task_status,
                    actor=actor,
                    summary=(
                        f"Resumed task '{task.title}' after approval {request.id} was {decision.lower()}."
                        if decision == ApprovalDecision.Decision.APPROVED
                        else f"Cancelled task '{task.title}' after approval {request.id} was denied."
                    ),
                    rationale=rationale_text,
                    correlation_id=correlation_id,
                    extra={"approval_request_id": str(request.id), "decision": decision},
                )
            if (
                run is not None
                and run.status == AgentRun.Status.WAITING_FOR_APPROVAL
                and not (
                    decision == ApprovalDecision.Decision.APPROVED
                    and engagement_stopped
                )
            ):
                run.status = (
                    AgentRun.Status.RUNNING
                    if decision == ApprovalDecision.Decision.APPROVED
                    else AgentRun.Status.CANCELLED
                )
                update_fields = ["status", "updated_at"]
                if decision == ApprovalDecision.Decision.APPROVED:
                    # Leave the lease unset so a worker can atomically claim
                    # and resume the run after the human decision.
                    run.lease_expires_at = None
                    update_fields.append("lease_expires_at")
                else:
                    run.finished_at = now
                    update_fields.append("finished_at")
                run.save(update_fields=update_fields)
            agent_services.record_agent_message(
                engagement=request.engagement,
                message_type=AgentMessage.MessageType.APPROVAL_RESULT,
                payload={
                    "approval_id": str(request.id),
                    "decision": decision,
                    "rationale": rationale_text,
                },
                task=task,
                agent_run=run,
                sender_type=AgentMessage.SenderType.HUMAN,
                sender_actor=actor,
                sender_name=(
                    actor.get_username()
                    if getattr(actor, "is_authenticated", False)
                    else "system"
                ),
                recipient_type=(
                    AgentMessage.RecipientType.AGENT
                    if run is not None
                    else AgentMessage.RecipientType.BROADCAST
                ),
                recipient=run.agent_id if run is not None else "",
                correlation_id=correlation_id,
            )

    if expired_in_transaction:
        raise ValidationError({"status": "Approval request has expired."})
    resolved = ApprovalRequest.objects.select_related(
        "engagement", "task", "agent_run", "requested_by", "decision"
    ).get(pk=approval_request.pk)
    if (
        decision == ApprovalDecision.Decision.APPROVED
        and resolved.action_type == ApprovalRequest.ActionType.SCOPE_CHANGE
    ):
        from apps.agents.autonomy import resume_scope_gate

        try:
            resume_scope_gate(approval=resolved, actor=actor)
        except Exception as exc:  # noqa: BLE001 - decision remains recorded
            record_event(
                engagement=resolved.engagement,
                event_type="approval.gate_failed",
                actor=actor,
                payload={
                    "approval_id": str(resolved.id),
                    "action_type": resolved.action_type,
                    "error": f"{type(exc).__name__}: {exc}"[:500],
                    "summary": (
                        f"Approved scope gate {resolved.id} could not be applied "
                        "automatically; human follow-up is required."
                    ),
                },
                task_id=resolved.task_id,
                agent_run_id=resolved.agent_run_id,
            )
    if resolved.action_type == ApprovalRequest.ActionType.RECON_EXPANSION:
        from apps.engagements.recon_scope import resolve_recon_expansion_gate

        try:
            resolve_recon_expansion_gate(approval=resolved, actor=actor)
        except Exception as exc:  # noqa: BLE001 - decision remains recorded
            record_event(
                engagement=resolved.engagement,
                event_type="approval.gate_failed",
                actor=actor,
                payload={
                    "approval_id": str(resolved.id),
                    "action_type": resolved.action_type,
                    "error": f"{type(exc).__name__}: {exc}"[:500],
                    "summary": (
                        f"Recon expansion gate {resolved.id} could not be applied "
                        "automatically; human follow-up is required."
                    ),
                },
                task_id=resolved.task_id,
                agent_run_id=resolved.agent_run_id,
            )
    if (
        resolved.action_type == ApprovalRequest.ActionType.EVIDENCE_PURGE
        and decision == ApprovalDecision.Decision.APPROVED
    ):
        from apps.evidence import services as evidence_services
        from apps.evidence.models import EvidenceArtifact

        try:
            artifact = EvidenceArtifact.objects.get(
                pk=(resolved.action or {}).get("artifact_id"),
                engagement=resolved.engagement,
            )
            evidence_services.request_or_execute_purge(
                artifact=artifact,
                actor=actor,
                reason=f"Approved purge via approval {resolved.id}.",
                approval=resolved,
            )
        except Exception as exc:  # noqa: BLE001 - decision remains recorded
            record_event(
                engagement=resolved.engagement,
                event_type="approval.gate_failed",
                actor=actor,
                payload={
                    "approval_id": str(resolved.id),
                    "action_type": resolved.action_type,
                    "error": f"{type(exc).__name__}: {exc}"[:500],
                    "summary": (
                        f"Approved evidence purge {resolved.id} could not be "
                        "executed; the artifact was not modified."
                    ),
                },
            )
    if (
        resolved.action_type == ApprovalRequest.ActionType.EVIDENCE_PURGE
        and decision == ApprovalDecision.Decision.DENIED
    ):
        from apps.evidence.models import EvidencePurgeRequest

        EvidencePurgeRequest.objects.filter(
            approval=resolved,
            status=EvidencePurgeRequest.Status.PENDING_APPROVAL,
        ).update(
            status=EvidencePurgeRequest.Status.DENIED,
            failure_reason=rationale_text or "Purge approval denied.",
            updated_at=timezone.now(),
        )
    # Plan checkpoints and conflict escalations are bound to specific durable
    # records via provenance; resolve only that affected branch.
    provenance = resolved.provenance if isinstance(resolved.provenance, dict) else {}
    try:
        if provenance.get("source") == "plan_step":
            from apps.agents import planner

            planner.resolve_plan_step_approval(approval=resolved, actor=actor)
        elif provenance.get("source") == "conflict_escalation":
            from apps.agents import conflicts

            conflicts.resolve_conflict_escalation(approval=resolved, actor=actor)
        elif provenance.get("source") == "non_passing_poc":
            from apps.agents import poc_policy

            poc_policy.apply_non_passing_poc_acceptance(
                approval=resolved, actor=actor
            )
    except Exception as exc:  # noqa: BLE001 - decision remains recorded
        record_event(
            engagement=resolved.engagement,
            event_type="approval.gate_failed",
            actor=actor,
            payload={
                "approval_id": str(resolved.id),
                "action_type": resolved.action_type,
                "source": provenance.get("source"),
                "error": f"{type(exc).__name__}: {exc}"[:500],
                "summary": (
                    f"Approval {resolved.id} decision was recorded but its "
                    "workflow branch could not be resumed automatically."
                ),
            },
            task_id=resolved.task_id,
            agent_run_id=resolved.agent_run_id,
        )
    return resolved


def cancel_approval_request(*, approval_request: ApprovalRequest, actor) -> ApprovalRequest:
    if not can_approve_actions(actor, approval_request.engagement):
        raise PermissionDenied("Only engagement leads may cancel approvals.")
    now = timezone.now()
    correlation_id = str(uuid.uuid4())
    with transaction.atomic():
        request = ApprovalRequest.objects.select_for_update().select_related(
            "engagement", "task", "agent_run"
        ).get(pk=approval_request.pk)
        if request.status != ApprovalRequest.Status.PENDING:
            raise ValidationError(
                {"status": f"Approval request is already {request.status}."}
            )
        request.status = ApprovalRequest.Status.CANCELLED
        request.decided_at = now
        request.save(update_fields=["status", "decided_at", "updated_at"])
        summary = f"Cancelled approval request for tool '{request.tool_id}'."
        record_audit_event(
            engagement=request.engagement,
            actor=actor,
            action=EngagementAuditEvent.Action.APPROVAL_DECIDED,
            target_type="approval",
            target_id=str(request.id),
            summary=summary,
            details={"approval": _approval_snapshot(request)},
            correlation_id=correlation_id,
        )
        record_event(
            engagement=request.engagement,
            event_type="approval.cancelled",
            actor=actor,
            payload={
                "approval_id": str(request.id),
                "action_type": request.action_type,
                "status": request.status,
                "summary": summary,
            },
            correlation_id=correlation_id,
            task_id=request.task_id,
            agent_run_id=request.agent_run_id,
        )
    return request


def expire_stale_approvals(*, now=None, limit: int = 100) -> list[str]:
    stamp = now or timezone.now()
    ids = list(
        ApprovalRequest.objects.filter(
            status=ApprovalRequest.Status.PENDING, expires_at__lte=stamp
        )
        .order_by("expires_at")
        .values_list("id", flat=True)[:limit]
    )
    expired = []
    for request_id in ids:
        correlation_id = str(uuid.uuid4())
        with transaction.atomic():
            request = (
                ApprovalRequest.objects.select_for_update()
                .select_related("engagement", "task", "agent_run")
                .filter(
                    pk=request_id, status=ApprovalRequest.Status.PENDING
                )
                .first()
            )
            if request is None:
                continue
            request.status = ApprovalRequest.Status.EXPIRED
            request.decided_at = stamp
            request.save(update_fields=["status", "decided_at", "updated_at"])
            provenance = (
                request.provenance if isinstance(request.provenance, dict) else {}
            )
            if provenance.get("source") == "plan_step":
                try:
                    from apps.agents import planner

                    planner.resolve_plan_step_approval(
                        approval=request, actor=None
                    )
                except Exception:  # noqa: BLE001 - expiry remains recorded
                    pass
            elif provenance.get("source") == "conflict_escalation":
                try:
                    from apps.agents import conflicts

                    conflicts.resolve_conflict_escalation(
                        approval=request, actor=None
                    )
                except Exception:  # noqa: BLE001 - expiry remains recorded
                    pass
            elif provenance.get("source") == "recon_expansion":
                try:
                    from apps.engagements.recon_scope import (
                        resolve_recon_expansion_gate,
                    )

                    resolve_recon_expansion_gate(approval=request, actor=None)
                except Exception:  # noqa: BLE001 - expiry remains recorded
                    pass
            and_expected = request.task is not None and request.task.status == Task.Status.WAITING_FOR_APPROVAL
            if and_expected:
                _transition_waiting_task(
                    task=request.task,
                    new_status=Task.Status.FAILED,
                    actor=None,
                    summary=f"Task '{request.task.title}' failed because approval {request.id} expired.",
                    rationale="Approval request expired before a human decision.",
                    correlation_id=correlation_id,
                    extra={"approval_request_id": str(request.id)},
                )
            if request.agent_run is not None and request.agent_run.status == AgentRun.Status.WAITING_FOR_APPROVAL:
                request.agent_run.status = AgentRun.Status.FAILED
                request.agent_run.finished_at = stamp
                request.agent_run.error_message = "Approval request expired."
                request.agent_run.save(
                    update_fields=["status", "finished_at", "error_message", "updated_at"]
                )
            record_audit_event(
                engagement=request.engagement,
                actor=None,
                action=EngagementAuditEvent.Action.APPROVAL_EXPIRED,
                target_type="approval",
                target_id=str(request.id),
                summary=f"Approval request {request.id} expired.",
                details={"approval": _approval_snapshot(request)},
                correlation_id=correlation_id,
            )
            record_event(
                engagement=request.engagement,
                event_type="approval.expired",
                payload={
                    "approval_id": str(request.id),
                    "action_type": request.action_type,
                    "status": request.status,
                    "summary": f"Approval request {request.id} expired.",
                },
                correlation_id=correlation_id,
                task_id=request.task_id,
                agent_run_id=request.agent_run_id,
            )
            expired.append(str(request.id))
    return expired


def resolve_approval_for_action(
    *, engagement, approval_request_id, action: dict
) -> ApprovalRequest:
    """Validate an approved action-bound approval token for execution."""
    if not approval_request_id:
        raise ApprovalError("Explicit human approval is required.")
    try:
        request = ApprovalRequest.objects.select_related("decision").get(
            id=approval_request_id, engagement=engagement
        )
    except (ApprovalRequest.DoesNotExist, ValueError, TypeError) as exc:
        raise ApprovalError("Approval request was not found for this engagement.") from exc
    if request.status != ApprovalRequest.Status.APPROVED:
        raise ApprovalError(
            f"Approval request is {request.status}, not APPROVED."
        )
    if request.expires_at <= timezone.now():
        raise ApprovalError("Approval request has expired.")
    if not hasattr(request, "decision") or request.decision.decision != ApprovalDecision.Decision.APPROVED:
        raise ApprovalError("Approval decision is not an approval.")
    expected = action_fingerprint(action)
    if expected != request.action_fingerprint:
        raise ApprovalError(
            "Approval is bound to a different action or target; request a new approval."
        )
    return request
