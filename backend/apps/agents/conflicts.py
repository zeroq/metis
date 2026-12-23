"""Detection and escalation of conflicting agent observations/challenges (#30).

Conflicts are durable records linked to the source messages/finding. Escalation
creates an explicit human-attention gate; unrelated work keeps running while
the affected conflict is reviewed.
"""

from __future__ import annotations

import hashlib

from apps.approvals import services as approval_services
from apps.engagements.audit import record_audit_event
from apps.engagements.models import EngagementAuditEvent
from apps.events.sanitize import sanitize_data, sanitize_text
from apps.events.services import record_event
from django.db import transaction
from django.utils import timezone
from rest_framework.exceptions import PermissionDenied, ValidationError

from .models import AgentMessage, Conflict, OrchestrationDecision


def _short_hash(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:24]


def _observation_url(payload: dict) -> str:
    for key in ("url", "endpoint", "endpoint_url", "target"):
        value = payload.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip().lower()[:500]
    return ""


def _record_conflict(
    *,
    engagement,
    kind: str,
    dedupe_key: str,
    summary: str,
    details: dict,
    finding=None,
    finding_id=None,
    source_message=None,
) -> tuple[Conflict, bool]:
    fingerprint = hashlib.sha256(dedupe_key.encode("utf-8")).hexdigest()[:24]
    conflict, created = Conflict.objects.get_or_create(
        dedupe_key=f"conflict:{engagement.id}:{kind}:{fingerprint}"[:200],
        defaults={
            "engagement": engagement,
            "kind": kind,
            "summary": sanitize_text(summary, max_length=500),
            "details": sanitize_data(details),
            "finding": finding,
            "finding_id": (
                finding.id if finding is not None else finding_id
            ),
            "source_message": source_message,
        },
    )
    if not created:
        return conflict, False
    OrchestrationDecision.objects.get_or_create(
        idempotency_key=f"conflict-detected:{conflict.id}"[:200],
        defaults={
            "engagement": engagement,
            "action": OrchestrationDecision.Action.CONFLICT_DETECTED,
            "rationale": conflict.summary,
            "details": sanitize_data(
                {"conflict_id": str(conflict.id), "kind": conflict.kind, **details}
            ),
            "task": source_message.task if source_message is not None else None,
        },
    )
    record_event(
        engagement=engagement,
        event_type="conflict.detected",
        payload={
            "conflict_id": str(conflict.id),
            "kind": conflict.kind,
            "summary": conflict.summary,
            "details": details,
            "finding_id": str(finding.id) if finding is not None else None,
            "source_message_id": (
                str(source_message.id) if source_message is not None else None
            ),
        },
        correlation_id=(
            source_message.correlation_id if source_message is not None else None
        ),
        task_id=source_message.task_id if source_message is not None else None,
        finding_id=finding.id if finding is not None else None,
        agent_run_id=source_message.agent_run_id if source_message is not None else None,
    )
    record_audit_event(
        engagement=engagement,
        actor=None,
        action=EngagementAuditEvent.Action.CONFLICT_DETECTED,
        target_type="conflict",
        target_id=str(conflict.id),
        summary=conflict.summary,
        details={"conflict_id": str(conflict.id), "kind": conflict.kind, **details},
        rationale="Deterministic conflict detection over durable collaboration messages.",
    )
    return conflict, True


def _escalate_conflict(conflict: Conflict) -> Conflict:
    if conflict.status not in (Conflict.Status.OPEN,):
        return conflict
    if conflict.escalation_approval_id:
        return conflict
    engagement = conflict.engagement
    with transaction.atomic():
        approval = approval_services.request_human_attention(
            engagement=engagement,
            actor=None,
            task=conflict.source_message.task if conflict.source_message_id else None,
            agent_run=(
                conflict.source_message.agent_run
                if conflict.source_message_id
                else None
            ),
            reason=conflict.summary,
            rationale=(
                "Autonomous agents produced conflicting observations/challenges. "
                "The affected branch is escalated for an explicit human decision "
                "while unrelated authorized work continues."
            ),
            proposed_action={
                "conflict_id": str(conflict.id),
                "kind": conflict.kind,
                "finding_id": str(conflict.finding_id) if conflict.finding_id else None,
                "details": conflict.details,
                "resolution_options": ["RESOLVED", "DISMISSED"],
            },
            provenance={
                "source": "conflict_escalation",
                "conflict_id": str(conflict.id),
                "engagement_id": str(engagement.id),
                "kind": conflict.kind,
            },
        )
        conflict.escalation_approval = approval
        conflict.status = Conflict.Status.ACKNOWLEDGED
        conflict.save(
            update_fields=["escalation_approval", "status", "updated_at"]
        )
        OrchestrationDecision.objects.get_or_create(
            idempotency_key=f"conflict-escalated:{conflict.id}"[:200],
            defaults={
                "engagement": engagement,
                "action": OrchestrationDecision.Action.CONFLICT_ESCALATED,
                "rationale": (
                    f"Escalated {conflict.kind} conflict {conflict.id} to human "
                    f"attention approval {approval.id}."
                ),
                "details": sanitize_data(
                    {
                        "conflict_id": str(conflict.id),
                        "kind": conflict.kind,
                        "approval_id": str(approval.id),
                    }
                ),
            },
        )
        record_event(
            engagement=engagement,
            event_type="conflict.escalated",
            payload={
                "conflict_id": str(conflict.id),
                "kind": conflict.kind,
                "approval_id": str(approval.id),
                "summary": f"Escalated conflict: {conflict.summary}",
            },
            finding_id=conflict.finding_id,
            task_id=(
                conflict.source_message.task_id
                if conflict.source_message_id
                else None
            ),
        )
    return conflict


def detect_conflicts(*, engagement, limit: int = 500) -> dict:
    """Scan durable agent messages for conflicting results/observations."""
    messages = list(
        AgentMessage.objects.filter(engagement=engagement)
        .select_related("task", "agent_run")
        .order_by("created_at", "id")[:limit]
    )
    detected: list[str] = []
    escalated: list[str] = []

    # 1. Validation results that disagree for the same finding.
    validations: dict[str, list[AgentMessage]] = {}
    for message in messages:
        if (
            message.message_type == AgentMessage.MessageType.VALIDATION_RESULT
            and message.finding_id
        ):
            validations.setdefault(str(message.finding_id), []).append(message)
    for finding_id, items in validations.items():
        results = sorted(
            {
                str((item.payload or {}).get("result") or "").strip().upper()
                for item in items
                if str((item.payload or {}).get("result") or "").strip()
            }
        )
        if len(results) < 2:
            continue
        details = {
            "finding_id": finding_id,
            "results": results,
            "messages": [
                {
                    "message_id": str(item.id),
                    "sender": item.sender_name,
                    "agent_run_id": str(item.agent_run_id) if item.agent_run_id else None,
                    "result": str((item.payload or {}).get("result") or "").upper(),
                }
                for item in items
            ],
        }
        conflict, created = _record_conflict(
            engagement=engagement,
            kind=Conflict.Kind.VALIDATION_CONFLICT,
            dedupe_key=f"conflict:validation:{engagement.id}:{finding_id}:{_short_hash('|'.join(results))}",
            summary=(
                f"Conflicting validation results for finding {finding_id}: "
                + ", ".join(results)
            ),
            details=details,
            finding_id=finding_id,
            source_message=items[-1],
        )
        if created:
            detected.append(str(conflict.id))
            _escalate_conflict(conflict)
            escalated.append(str(conflict.id))

    # 2. Challenges raised against already-confirmed findings.
    for message in messages:
        if (
            message.message_type != AgentMessage.MessageType.CHALLENGE
            or not message.finding_id
        ):
            continue
        finding = message.finding_id
        from apps.findings.models import Finding

        finding_obj = Finding.objects.filter(
            pk=finding, engagement=engagement
        ).first()
        if finding_obj is None:
            continue
        confirmed_validation = any(
            str((item.payload or {}).get("result") or "").upper() == "CONFIRMED"
            for item in messages
            if item.message_type == AgentMessage.MessageType.VALIDATION_RESULT
            and item.finding_id == message.finding_id
        )
        if finding_obj.status not in (
            Finding.Status.CONFIRMED,
            Finding.Status.ACCEPTED_RISK,
        ) and not confirmed_validation:
            continue
        conflict, created = _record_conflict(
            engagement=engagement,
            kind=Conflict.Kind.CHALLENGE_CONFLICT,
            dedupe_key=f"conflict:challenge:{engagement.id}:{message.finding_id}:{message.id}",
            summary=(
                f"Challenge raised by {message.sender_name or 'agent'} against "
                f"{finding_obj.status.lower()} finding '{finding_obj.title}'"
            ),
            details={
                "finding_id": str(finding_obj.id),
                "finding_status": finding_obj.status,
                "challenge_message_id": str(message.id),
                "challenge": sanitize_data(message.payload or {}),
                "sender": message.sender_name,
            },
            finding=finding_obj,
            source_message=message,
        )
        if created:
            detected.append(str(conflict.id))
            _escalate_conflict(conflict)
            escalated.append(str(conflict.id))

    # 3. Observations for the same URL/method that disagree on status code.
    observations: dict[str, list[AgentMessage]] = {}
    for message in messages:
        if message.message_type != AgentMessage.MessageType.OBSERVATION:
            continue
        payload = message.payload if isinstance(message.payload, dict) else {}
        url = _observation_url(payload)
        if not url:
            continue
        method = str(payload.get("method") or "GET").upper()
        observations.setdefault(f"{method} {url}", []).append(message)
    for key, items in observations.items():
        statuses = sorted(
            {
                int((item.payload or {}).get("status_code"))
                for item in items
                if isinstance((item.payload or {}).get("status_code"), (int, float))
                and not isinstance((item.payload or {}).get("status_code"), bool)
            }
        )
        if len(statuses) < 2:
            continue
        details = {
            "observation_key": key,
            "status_codes": statuses,
            "messages": [
                {
                    "message_id": str(item.id),
                    "sender": item.sender_name,
                    "status_code": (item.payload or {}).get("status_code"),
                    "agent_run_id": str(item.agent_run_id) if item.agent_run_id else None,
                }
                for item in items
            ],
        }
        conflict, created = _record_conflict(
            engagement=engagement,
            kind=Conflict.Kind.OBSERVATION_CONFLICT,
            dedupe_key=f"conflict:observation:{engagement.id}:{_short_hash(key)}:{_short_hash(','.join(map(str, statuses)))}",
            summary=(
                f"Conflicting observations for {key}: status codes "
                + ", ".join(str(code) for code in statuses)
            ),
            details=details,
            source_message=items[-1],
        )
        if created:
            detected.append(str(conflict.id))
            _escalate_conflict(conflict)
            escalated.append(str(conflict.id))

    return {
        "detected": len(detected),
        "escalated": len(escalated),
        "conflict_ids": detected,
    }


def resolve_conflict(
    *,
    conflict: Conflict,
    actor,
    resolution: str,
    status: str = Conflict.Status.RESOLVED,
    rationale: str = "",
) -> Conflict:
    from apps.accounts.permissions import (
        can_approve_actions,
        can_manage_findings,
        can_review_findings,
    )

    engagement = conflict.engagement
    if not (
        can_approve_actions(actor, engagement)
        or can_review_findings(actor, engagement)
        or can_manage_findings(actor, engagement)
    ):
        raise PermissionDenied(
            "Only authorized reviewers, leads, or operators may resolve conflicts."
        )
    if status not in (Conflict.Status.RESOLVED, Conflict.Status.DISMISSED):
        raise ValidationError(
            {"status": "Status must be RESOLVED or DISMISSED."}
        )
    resolution_text = sanitize_text((resolution or "").strip(), max_length=4000)
    if not resolution_text:
        raise ValidationError({"resolution": "A resolution rationale is required."})
    rationale_text = sanitize_text((rationale or "").strip(), max_length=2000)
    now = timezone.now()
    with transaction.atomic():
        locked = Conflict.objects.select_for_update().select_related(
            "escalation_approval"
        ).get(pk=conflict.pk)
        if locked.status in (Conflict.Status.RESOLVED, Conflict.Status.DISMISSED):
            raise ValidationError(
                {"status": f"Conflict is already {locked.status}."}
            )
        locked.status = status
        locked.resolution = resolution_text
        locked.resolved_by = (
            actor if getattr(actor, "is_authenticated", False) else None
        )
        locked.resolved_at = now
        locked.save(
            update_fields=[
                "status",
                "resolution",
                "resolved_by",
                "resolved_at",
                "updated_at",
            ]
        )
        pending = locked.escalation_approval
        if pending is not None and pending.status == "PENDING":
            pending.status = "CANCELLED"
            pending.decided_at = now
            pending.save(update_fields=["status", "decided_at", "updated_at"])
        OrchestrationDecision.objects.get_or_create(
            idempotency_key=f"conflict-resolved:{locked.id}:{status}"[:200],
            defaults={
                "engagement": engagement,
                "action": OrchestrationDecision.Action.CONFLICT_RESOLVED,
                "rationale": resolution_text,
                "details": sanitize_data(
                    {
                        "conflict_id": str(locked.id),
                        "kind": locked.kind,
                        "status": status,
                        "resolution": resolution_text,
                        "resolved_by": (
                            actor.get_username()
                            if getattr(actor, "is_authenticated", False)
                            else None
                        ),
                    }
                ),
            },
        )
        record_event(
            engagement=engagement,
            event_type="conflict.resolved",
            actor=actor,
            payload={
                "conflict_id": str(locked.id),
                "kind": locked.kind,
                "status": status,
                "resolution": resolution_text,
                "summary": f"{status.title()} conflict: {locked.summary}",
            },
            finding_id=locked.finding_id,
        )
        record_audit_event(
            engagement=engagement,
            actor=actor,
            action=EngagementAuditEvent.Action.CONFLICT_RESOLVED,
            target_type="conflict",
            target_id=str(locked.id),
            summary=f"{status.title()} conflict {locked.id}.",
            details={
                "conflict_id": str(locked.id),
                "kind": locked.kind,
                "status": status,
                "resolution": resolution_text,
            },
            rationale=rationale_text or resolution_text[:500],
        )
    return locked


def resolve_conflict_escalation(*, approval, actor) -> None:
    provenance = approval.provenance if isinstance(approval.provenance, dict) else {}
    if provenance.get("source") != "conflict_escalation":
        return
    conflict_id = provenance.get("conflict_id")
    if not conflict_id:
        return
    conflict = Conflict.objects.filter(
        pk=conflict_id, engagement=approval.engagement
    ).first()
    if conflict is None or conflict.status in (
        Conflict.Status.RESOLVED,
        Conflict.Status.DISMISSED,
    ):
        return
    approved = approval.status == approval.Status.APPROVED
    decision_label = approval.status.lower()
    rationale_text = ""
    try:
        decision = approval.decision
        rationale_text = decision.rationale if decision is not None else ""
    except Exception:  # noqa: BLE001
        rationale_text = ""
    resolution = (
        f"Human decision {decision_label}"
        + (f": {rationale_text}" if rationale_text else ".")
    )
    status = Conflict.Status.RESOLVED if approved else Conflict.Status.DISMISSED
    now = timezone.now()
    with transaction.atomic():
        locked = Conflict.objects.select_for_update().get(pk=conflict.pk)
        if locked.status in (Conflict.Status.RESOLVED, Conflict.Status.DISMISSED):
            return
        locked.status = status
        locked.resolution = sanitize_text(resolution, max_length=4000)
        locked.resolved_by = (
            actor if getattr(actor, "is_authenticated", False) else None
        )
        locked.resolved_at = now
        locked.save(
            update_fields=[
                "status",
                "resolution",
                "resolved_by",
                "resolved_at",
                "updated_at",
            ]
        )
        OrchestrationDecision.objects.get_or_create(
            idempotency_key=f"conflict-escalation-resolved:{approval.id}"[:200],
            defaults={
                "engagement": approval.engagement,
                "action": OrchestrationDecision.Action.CONFLICT_RESOLVED,
                "rationale": locked.resolution,
                "details": sanitize_data(
                    {
                        "conflict_id": str(locked.id),
                        "kind": locked.kind,
                        "status": status,
                        "approval_id": str(approval.id),
                        "decision": approval.status,
                    }
                ),
            },
        )
        record_event(
            engagement=approval.engagement,
            event_type="conflict.resolved",
            actor=actor,
            payload={
                "conflict_id": str(locked.id),
                "kind": locked.kind,
                "status": status,
                "resolution": locked.resolution,
                "approval_id": str(approval.id),
                "summary": f"{status.title()} conflict: {locked.summary}",
            },
            finding_id=locked.finding_id,
        )
        record_audit_event(
            engagement=approval.engagement,
            actor=actor,
            action=EngagementAuditEvent.Action.CONFLICT_RESOLVED,
            target_type="conflict",
            target_id=str(locked.id),
            summary=f"{status.title()} escalated conflict {locked.id}.",
            details={
                "conflict_id": str(locked.id),
                "kind": locked.kind,
                "status": status,
                "approval_id": str(approval.id),
                "decision": approval.status,
            },
            rationale=rationale_text or locked.resolution[:500],
        )
