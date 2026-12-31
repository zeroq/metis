"""Finding lifecycle services: validation gates, challenges, duplicates, audits."""

import uuid

from apps.accounts.permissions import (
    can_manage_findings,
    can_review_findings,
)
from apps.agents import services as agent_services
from apps.agents.models import AgentMessage
from apps.engagements.audit import record_audit_event
from apps.engagements.models import EngagementAuditEvent
from apps.events.services import record_event
from apps.evidence.models import EvidenceArtifact
from apps.tasks.models import Task
from django.db import transaction
from django.utils import timezone
from rest_framework.exceptions import PermissionDenied, ValidationError

from .models import Finding, FindingChallenge, FindingTransition

ALLOWED_TRANSITIONS: dict[str, frozenset[str]] = {
    Finding.Status.NEW: frozenset(
        {
            Finding.Status.TRIAGE,
            Finding.Status.NEEDS_EVIDENCE,
            Finding.Status.VALIDATING,
            Finding.Status.NEEDS_HUMAN_REVIEW,
        }
    ),
    Finding.Status.TRIAGE: frozenset(
        {
            Finding.Status.NEEDS_EVIDENCE,
            Finding.Status.VALIDATING,
            Finding.Status.FALSE_POSITIVE,
            Finding.Status.INCONCLUSIVE,
            Finding.Status.DUPLICATE,
            Finding.Status.NEEDS_HUMAN_REVIEW,
            Finding.Status.CLOSED,
        }
    ),
    Finding.Status.NEEDS_EVIDENCE: frozenset(
        {
            Finding.Status.TRIAGE,
            Finding.Status.VALIDATING,
            Finding.Status.INCONCLUSIVE,
            Finding.Status.NEEDS_HUMAN_REVIEW,
        }
    ),
    Finding.Status.VALIDATING: frozenset(
        {
            Finding.Status.NEEDS_EVIDENCE,
            Finding.Status.CONFIRMED,
            Finding.Status.FALSE_POSITIVE,
            Finding.Status.INCONCLUSIVE,
            Finding.Status.DUPLICATE,
            Finding.Status.NEEDS_HUMAN_REVIEW,
        }
    ),
    Finding.Status.CONFIRMED: frozenset(
        {
            Finding.Status.VALIDATING,
            Finding.Status.NEEDS_HUMAN_REVIEW,
            Finding.Status.ACCEPTED_RISK,
            Finding.Status.CLOSED,
        }
    ),
    Finding.Status.FALSE_POSITIVE: frozenset(
        {Finding.Status.TRIAGE, Finding.Status.NEEDS_HUMAN_REVIEW, Finding.Status.CLOSED}
    ),
    Finding.Status.INCONCLUSIVE: frozenset(
        {
            Finding.Status.TRIAGE,
            Finding.Status.NEEDS_EVIDENCE,
            Finding.Status.VALIDATING,
            Finding.Status.NEEDS_HUMAN_REVIEW,
            Finding.Status.CLOSED,
        }
    ),
    Finding.Status.DUPLICATE: frozenset(
        {Finding.Status.TRIAGE, Finding.Status.NEEDS_HUMAN_REVIEW, Finding.Status.CLOSED}
    ),
    Finding.Status.NEEDS_HUMAN_REVIEW: frozenset(
        {
            Finding.Status.TRIAGE,
            Finding.Status.NEEDS_EVIDENCE,
            Finding.Status.VALIDATING,
            Finding.Status.CONFIRMED,
            Finding.Status.FALSE_POSITIVE,
            Finding.Status.INCONCLUSIVE,
            Finding.Status.DUPLICATE,
            Finding.Status.ACCEPTED_RISK,
            Finding.Status.CLOSED,
        }
    ),
    Finding.Status.ACCEPTED_RISK: frozenset(
        {Finding.Status.NEEDS_HUMAN_REVIEW, Finding.Status.CLOSED}
    ),
    Finding.Status.CLOSED: frozenset({Finding.Status.TRIAGE}),
}

REVIEW_ONLY_TARGETS = frozenset(
    {
        Finding.Status.CONFIRMED,
        Finding.Status.FALSE_POSITIVE,
        Finding.Status.INCONCLUSIVE,
        Finding.Status.ACCEPTED_RISK,
        Finding.Status.CLOSED,
    }
)

REVIEW_TARGETS = REVIEW_ONLY_TARGETS | {Finding.Status.NEEDS_HUMAN_REVIEW}


def _actor_name(actor, fallback: str = "system") -> str:
    if actor is None:
        return fallback
    if getattr(actor, "is_authenticated", False):
        return actor.get_username()
    return fallback


def _safe_metadata(value) -> dict:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ValidationError({"metadata": "Must be a JSON object."})
    return value


def _resolve_tasks(engagement, task_ids) -> list[Task]:
    ids = list(task_ids or [])
    if not ids:
        return []
    tasks = list(Task.objects.filter(id__in=ids, engagement=engagement))
    if len(tasks) != len(set(ids)):
        raise ValidationError(
            {"task_ids": "All linked tasks must belong to this engagement."}
        )
    return tasks


def _validate_links(engagement, target, endpoint, duplicate_of, finding_id=None) -> None:
    if target is not None and target.engagement_id != engagement.id:
        raise ValidationError({"target_id": "Target must belong to this engagement."})
    if endpoint is not None and endpoint.engagement_id != engagement.id:
        raise ValidationError({"endpoint_id": "Endpoint must belong to this engagement."})
    if target is not None and endpoint is not None and endpoint.target_id != target.id:
        raise ValidationError(
            {"endpoint_id": "Endpoint must belong to the selected target."}
        )
    if duplicate_of is not None:
        if duplicate_of.engagement_id != engagement.id:
            raise ValidationError(
                {"duplicate_of_id": "Duplicate finding must belong to this engagement."}
            )
        if finding_id is not None and duplicate_of.id == finding_id:
            raise ValidationError(
                {"duplicate_of_id": "A finding cannot duplicate itself."}
            )
        seen = {duplicate_of.id}
        cursor = duplicate_of
        while cursor.duplicate_of_id is not None:
            if cursor.duplicate_of_id in seen or cursor.duplicate_of_id == finding_id:
                raise ValidationError(
                    {"duplicate_of_id": "Duplicate relationship cycle detected."}
                )
            seen.add(cursor.duplicate_of_id)
            cursor = Finding.objects.get(pk=cursor.duplicate_of_id)


def finding_snapshot(finding: Finding) -> dict:
    return {
        "id": str(finding.id),
        "title": finding.title,
        "description": finding.description,
        "severity": finding.severity,
        "confidence": finding.confidence,
        "status": finding.status,
        "target_id": str(finding.target_id) if finding.target_id else None,
        "endpoint_id": str(finding.endpoint_id) if finding.endpoint_id else None,
        "reported_by": finding.reported_by.get_username()
        if finding.reported_by_id
        else finding.reported_by_name or None,
        "reported_by_name": finding.reported_by_name,
        "reported_by_agent_run_id": (
            str(finding.reported_by_agent_run_id)
            if finding.reported_by_agent_run_id
            else None
        ),
        "validation_rationale": finding.validation_rationale,
        "reviewed_by": finding.reviewed_by.get_username()
        if finding.reviewed_by_id
        else None,
        "reviewed_at": finding.reviewed_at.isoformat() if finding.reviewed_at else None,
        "duplicate_of_id": str(finding.duplicate_of_id) if finding.duplicate_of_id else None,
        "task_ids": sorted(
            str(task_id) for task_id in finding.tasks.values_list("id", flat=True)
        ),
        "metadata": finding.metadata,
    }


def evidence_ids_for_finding(finding: Finding) -> list[str]:
    return sorted(
        str(evidence_id)
        for evidence_id in EvidenceArtifact.objects.filter(
            engagement_id=finding.engagement_id, finding_id=finding.id
        ).values_list("id", flat=True)
    )


def _record_message(
    *,
    finding: Finding,
    message_type: str,
    payload: dict,
    actor,
    actor_name: str | None = None,
    recipient_type: str = AgentMessage.RecipientType.BROADCAST,
    recipient: str = "",
    correlation_id: str | None = None,
):
    return agent_services.record_agent_message(
        engagement=finding.engagement,
        message_type=message_type,
        payload=payload,
        finding_id=finding.id,
        sender_type=(
            AgentMessage.SenderType.HUMAN
            if getattr(actor, "is_authenticated", False)
            else AgentMessage.SenderType.SYSTEM
        ),
        sender_actor=actor if getattr(actor, "is_authenticated", False) else None,
        sender_name=actor_name if actor_name is not None else _actor_name(actor),
        recipient_type=recipient_type,
        recipient=recipient,
        correlation_id=correlation_id,
    )


def create_finding(
    *, engagement, actor, data: dict, system_actor: bool = False
) -> Finding:
    if not system_actor and not (
        can_manage_findings(actor, engagement)
        or can_review_findings(actor, engagement)
    ):
        raise PermissionDenied(
            "Only engagement leads, operators, and reviewers may create findings."
        )
    title = (data.get("title") or "").strip()
    if not title:
        raise ValidationError({"title": "Title is required."})
    idempotency_key = (data.get("idempotency_key") or "").strip()[:200] or None
    if idempotency_key:
        existing = Finding.objects.filter(
            engagement=engagement, idempotency_key=idempotency_key
        ).first()
        if existing is not None:
            return existing
    severity = data.get("severity") or Finding.Severity.MEDIUM
    confidence = data.get("confidence") or Finding.Confidence.MEDIUM
    if severity not in Finding.Severity.values:
        raise ValidationError({"severity": "Invalid severity."})
    if confidence not in Finding.Confidence.values:
        raise ValidationError({"confidence": "Invalid confidence."})
    target = data.get("target")
    endpoint = data.get("endpoint")
    if endpoint is not None and target is None:
        target = endpoint.target
    duplicate_of = data.get("duplicate_of")
    _validate_links(engagement, target, endpoint, duplicate_of)
    tasks = _resolve_tasks(engagement, data.get("task_ids"))
    metadata = _safe_metadata(data.get("metadata"))
    reported_name = (
        (data.get("reported_by_name") or "").strip()
        or _actor_name(actor, "reporter")
    )[:160]

    finding = Finding(
        id=uuid.uuid4(),
        engagement=engagement,
        title=title[:200],
        description=data.get("description") or "",
        severity=severity,
        confidence=confidence,
        status=Finding.Status.NEW,
        target=target,
        endpoint=endpoint,
        reported_by=actor if getattr(actor, "is_authenticated", False) else None,
        reported_by_name=reported_name,
        reported_by_agent_run_id=data.get("reported_by_agent_run_id"),
        validation_rationale=data.get("validation_rationale") or "",
        metadata=metadata,
        idempotency_key=idempotency_key,
    )
    correlation_id = str(uuid.uuid4())
    with transaction.atomic():
        finding.save()
        if tasks:
            finding.tasks.set(tasks)
        FindingTransition.objects.create(
            finding=finding,
            engagement=engagement,
            from_status="",
            to_status=Finding.Status.NEW,
            actor=actor if getattr(actor, "is_authenticated", False) else None,
            actor_name=reported_name,
            rationale="Finding reported.",
        )
        case = finding_snapshot(finding)
        summary = f"Created finding '{finding.title}'."
        record_audit_event(
            engagement=engagement,
            actor=actor,
            action=EngagementAuditEvent.Action.FINDING_CREATED,
            target_type="finding",
            target_id=str(finding.id),
            summary=summary,
            details={"finding": case},
            correlation_id=correlation_id,
        )
        record_event(
            engagement=engagement,
            event_type="finding.created",
            actor=actor,
            payload={
                **case,
                "finding_id": str(finding.id),
                "summary": summary,
            },
            correlation_id=correlation_id,
            finding_id=finding.id,
            task_id=finding.tasks.first().id if tasks else None,
        )
        _record_message(
            finding=finding,
            message_type=AgentMessage.MessageType.FINDING_CREATED,
            payload={
                "finding_id": str(finding.id),
                "summary": summary,
                "severity": finding.severity,
                "confidence": finding.confidence,
            },
            actor=actor,
            actor_name=reported_name,
            correlation_id=correlation_id,
        )
    return finding


def update_finding(
    *, finding: Finding, actor, changes: dict, rationale: str = ""
) -> Finding:
    if not (
        can_manage_findings(actor, finding.engagement)
        or can_review_findings(actor, finding.engagement)
    ):
        raise PermissionDenied("You may not update findings for this engagement.")
    updates = dict(changes)
    status = updates.pop("status", None)
    target = updates.pop("target", None) if "target_id" in updates else None
    if "target_id" in changes:
        target_id = changes.get("target_id")
        target = (
            finding.engagement.targets.filter(pk=target_id).first()
            if target_id
            else None
        )
        if target_id and target is None:
            raise ValidationError({"target_id": "Target must belong to this engagement."})
    endpoint = None
    if "endpoint_id" in changes:
        endpoint_id = changes.get("endpoint_id")
        endpoint = (
            finding.engagement.endpoints.filter(pk=endpoint_id).first()
            if endpoint_id
            else None
        )
        if endpoint_id and endpoint is None:
            raise ValidationError(
                {"endpoint_id": "Endpoint must belong to this engagement."}
            )
    duplicate_of = finding.duplicate_of
    if "duplicate_of_id" in changes:
        duplicate_id = changes.get("duplicate_of_id")
        duplicate_of = (
            finding.engagement.findings.filter(pk=duplicate_id).first()
            if duplicate_id
            else None
        )
        if duplicate_id and duplicate_of is None:
            raise ValidationError(
                {"duplicate_of_id": "Duplicate finding must belong to this engagement."}
            )
    task_ids = changes.get("task_ids")
    tasks = _resolve_tasks(finding.engagement, task_ids) if task_ids is not None else None
    if "target_id" in changes and "endpoint_id" not in changes:
        endpoint = finding.endpoint if finding.endpoint else None
    if "endpoint_id" in changes and "target_id" not in changes:
        target = endpoint.target if endpoint is not None else finding.target
    if endpoint is not None and target is None:
        target = endpoint.target
    if "target_id" in changes or "endpoint_id" in changes:
        _validate_links(finding.engagement, target, endpoint, duplicate_of, finding.id)
    elif duplicate_of is not None and "duplicate_of_id" in changes:
        _validate_links(finding.engagement, None, None, duplicate_of, finding.id)

    before = finding_snapshot(finding)
    changed_fields = []
    simple = {
        "title": lambda value: (value or "").strip()[:200],
        "description": lambda value: value or "",
        "severity": lambda value: value,
        "confidence": lambda value: value,
        "validation_rationale": lambda value: value or "",
        "metadata": _safe_metadata,
    }
    for field, transform in simple.items():
        if field not in updates:
            continue
        value = transform(updates[field])
        if field == "title" and not value:
            raise ValidationError({"title": "Title cannot be blank."})
        if field == "severity" and value not in Finding.Severity.values:
            raise ValidationError({"severity": "Invalid severity."})
        if field == "confidence" and value not in Finding.Confidence.values:
            raise ValidationError({"confidence": "Invalid confidence."})
        if getattr(finding, field) != value:
            setattr(finding, field, value)
            changed_fields.append(field)
    if "target_id" in changes and finding.target_id != (target.id if target else None):
        finding.target = target
        changed_fields.append("target_id")
    if "endpoint_id" in changes and finding.endpoint_id != (
        endpoint.id if endpoint else None
    ):
        finding.endpoint = endpoint
        changed_fields.append("endpoint_id")
    if "duplicate_of_id" in changes and finding.duplicate_of_id != (
        duplicate_of.id if duplicate_of else None
    ):
        finding.duplicate_of = duplicate_of
        changed_fields.append("duplicate_of_id")
    tasks_changed = False
    if tasks is not None:
        current = set(finding.tasks.values_list("id", flat=True))
        tasks_changed = current != {task.id for task in tasks}
    if changed_fields or tasks_changed:
        correlation_id = str(uuid.uuid4())
        with transaction.atomic():
            finding.save()
            if tasks is not None:
                finding.tasks.set(tasks)
            after = finding_snapshot(finding)
            summary = f"Updated finding '{finding.title}'."
            all_changes = changed_fields + (["task_ids"] if tasks_changed else [])
            record_audit_event(
                engagement=finding.engagement,
                actor=actor,
                action=EngagementAuditEvent.Action.FINDING_UPDATED,
                target_type="finding",
                target_id=str(finding.id),
                summary=summary,
                details={
                    "before": before,
                    "after": after,
                    "changed_fields": all_changes,
                },
                rationale=(rationale or "").strip(),
                correlation_id=correlation_id,
            )
            record_event(
                engagement=finding.engagement,
                event_type="finding.updated",
                actor=actor,
                payload={
                    **after,
                    "finding_id": str(finding.id),
                    "before": before,
                    "after": after,
                    "changed_fields": all_changes,
                    "summary": summary,
                },
                correlation_id=correlation_id,
                finding_id=finding.id,
            )
            _record_message(
                finding=finding,
                message_type=AgentMessage.MessageType.FINDING_UPDATED,
                payload={"finding_id": str(finding.id), "summary": summary},
                actor=actor,
                correlation_id=correlation_id,
            )
    if status is not None and status != finding.status:
        return transition_finding(
            finding=finding,
            actor=actor,
            to_status=status,
            rationale=rationale,
            duplicate_of=duplicate_of if status == Finding.Status.DUPLICATE else None,
        )
    return finding


def transition_finding(
    *,
    finding: Finding,
    actor,
    to_status: str,
    rationale: str = "",
    duplicate_of: Finding | None = None,
    system_actor_name: str | None = None,
) -> Finding:
    if to_status not in Finding.Status.values:
        raise ValidationError({"status": "Invalid finding status."})
    if to_status == finding.status:
        raise ValidationError(
            {"status": f"Finding is already {finding.status}."}
        )
    if to_status not in ALLOWED_TRANSITIONS.get(finding.status, frozenset()):
        raise ValidationError(
            {"status": f"Cannot transition finding from {finding.status} to {to_status}."}
        )
    system_agent = bool((system_actor_name or "").strip())
    is_reviewer = system_agent or can_review_findings(actor, finding.engagement)
    is_manager = system_agent or can_manage_findings(actor, finding.engagement)
    if not (is_reviewer or is_manager):
        raise PermissionDenied("You may not transition findings for this engagement.")
    if to_status in REVIEW_ONLY_TARGETS and not is_reviewer:
        raise PermissionDenied(
            "Only engagement leads and reviewers may record finding review outcomes."
        )
    if to_status == Finding.Status.CONFIRMED:
        from apps.evidence import services as evidence_services
        from apps.traffic.services import finding_has_bound_traffic_evidence

        has_direct_evidence = EvidenceArtifact.objects.filter(
            engagement_id=finding.engagement_id,
            finding_id=finding.id,
            purged_at__isnull=True,
        ).exists()
        if not has_direct_evidence and not finding_has_bound_traffic_evidence(finding):
            raise ValidationError(
                {
                    "status": "A finding cannot be CONFIRMED without linked validation evidence."
                }
            )
        unresolved_evidence = evidence_services.unresolved_review_artifacts(
            engagement=finding.engagement,
            artifact_ids=evidence_services.linked_artifact_ids_for_finding(finding),
        )
        if unresolved_evidence:
            artifact_ids = ", ".join(str(item.id) for item in unresolved_evidence[:5])
            raise ValidationError(
                {
                    "status": (
                        "A finding cannot be CONFIRMED while linked evidence requires "
                        "sensitive-data review or redaction resolution: "
                        f"{artifact_ids}."
                    )
                }
            )
        if not is_reviewer:
            raise PermissionDenied(
                "Only engagement leads and reviewers may confirm findings."
            )
    duplicate_target = duplicate_of if duplicate_of is not None else finding.duplicate_of
    if to_status == Finding.Status.DUPLICATE:
        if duplicate_target is None:
            raise ValidationError(
                {"duplicate_of_id": "DUPLICATE status requires a canonical duplicate finding."}
            )
        _validate_links(
            finding.engagement, None, None, duplicate_target, finding.id
        )
    rationale_text = (rationale or "").strip()
    before = finding_snapshot(finding)
    correlation_id = str(uuid.uuid4())
    now = timezone.now()
    with transaction.atomic():
        finding.status = to_status
        update_fields = ["status", "updated_at"]
        if duplicate_of is not None:
            _validate_links(finding.engagement, None, None, duplicate_of, finding.id)
            finding.duplicate_of = duplicate_of
            update_fields.append("duplicate_of")
        if to_status in REVIEW_TARGETS or to_status == Finding.Status.CONFIRMED:
            finding.reviewed_by = (
                actor if getattr(actor, "is_authenticated", False) else None
            )
            finding.reviewed_at = now
            finding.validation_rationale = rationale_text or finding.validation_rationale
            update_fields.extend(
                ["reviewed_by", "reviewed_at", "validation_rationale"]
            )
        finding.save(update_fields=update_fields)
        FindingTransition.objects.create(
            finding=finding,
            engagement=finding.engagement,
            from_status=before["status"],
            to_status=to_status,
            actor=actor if getattr(actor, "is_authenticated", False) else None,
            actor_name=(system_actor_name or _actor_name(actor)),
            rationale=rationale_text,
            metadata={"duplicate_of_id": str(finding.duplicate_of_id) if finding.duplicate_of_id else None},
        )
        after = finding_snapshot(finding)
        summary = (
            f"Transitioned finding '{finding.title}' from {before['status']} to {to_status}."
        )
        record_audit_event(
            engagement=finding.engagement,
            actor=actor,
            action=EngagementAuditEvent.Action.FINDING_TRANSITIONED,
            target_type="finding",
            target_id=str(finding.id),
            summary=summary,
            details={
                "before": before,
                "after": after,
                "changed_fields": ["status"],
            },
            rationale=rationale_text,
            correlation_id=correlation_id,
        )
        record_event(
            engagement=finding.engagement,
            event_type="finding.transitioned",
            actor=actor,
            payload={
                **after,
                "finding_id": str(finding.id),
                "before": before,
                "after": after,
                "summary": summary,
            },
            correlation_id=correlation_id,
            finding_id=finding.id,
        )
        message_type = (
            AgentMessage.MessageType.VALIDATION_RESULT
            if to_status in REVIEW_TARGETS
            else AgentMessage.MessageType.FINDING_UPDATED
        )
        payload = (
            {
                "finding_id": str(finding.id),
                "result": to_status,
                "summary": summary,
                "rationale": rationale_text,
            }
            if message_type == AgentMessage.MessageType.VALIDATION_RESULT
            else {
                "finding_id": str(finding.id),
                "summary": summary,
                "status": to_status,
            }
        )
        _record_message(
            finding=finding,
            message_type=message_type,
            payload=payload,
            actor=actor,
            actor_name=(system_actor_name or _actor_name(actor)),
            correlation_id=correlation_id,
        )
    return finding


def create_finding_challenge(
    *,
    finding: Finding,
    actor,
    message: str,
    kind: str = FindingChallenge.Kind.CHALLENGE,
    agent_name: str = "",
    agent_run_id=None,
) -> FindingChallenge:
    if not (
        can_manage_findings(actor, finding.engagement)
        or can_review_findings(actor, finding.engagement)
    ):
        raise PermissionDenied("You may not challenge findings for this engagement.")
    if kind not in FindingChallenge.Kind.values:
        raise ValidationError({"kind": "Unsupported challenge kind."})
    message_text = (message or "").strip()
    if not message_text:
        raise ValidationError({"message": "A challenge or evidence request is required."})
    raised_name = (
        (agent_name or "").strip()
        or _actor_name(actor, "agent")
    )[:160]
    correlation_id = str(uuid.uuid4())
    challenge = FindingChallenge(
        id=uuid.uuid4(),
        finding=finding,
        engagement=finding.engagement,
        kind=kind,
        message=message_text,
        status=FindingChallenge.Status.OPEN,
        raised_by=actor if getattr(actor, "is_authenticated", False) else None,
        raised_by_name=raised_name,
        raised_by_agent_run_id=agent_run_id,
    )
    with transaction.atomic():
        challenge.save()
        summary = f"Raised {kind.lower()} on finding '{finding.title}'."
        record_audit_event(
            engagement=finding.engagement,
            actor=actor,
            action=EngagementAuditEvent.Action.FINDING_CHALLENGED,
            target_type="finding",
            target_id=str(finding.id),
            summary=summary,
            details={
                "challenge_id": str(challenge.id),
                "kind": kind,
                "message": message_text,
                "raised_by": raised_name,
            },
            rationale=message_text,
            correlation_id=correlation_id,
        )
        record_event(
            engagement=finding.engagement,
            event_type="finding.challenged",
            actor=actor,
            payload={
                "finding_id": str(finding.id),
                "challenge_id": str(challenge.id),
                "kind": kind,
                "message": message_text,
                "status": challenge.status,
                "summary": summary,
            },
            correlation_id=correlation_id,
            finding_id=finding.id,
        )
        if kind == FindingChallenge.Kind.EVIDENCE_REQUEST:
            _record_message(
                finding=finding,
                message_type=AgentMessage.MessageType.EVIDENCE_REQUEST,
                payload={
                    "finding_id": str(finding.id),
                    "request": message_text,
                    "challenge_id": str(challenge.id),
                },
                actor=actor,
                actor_name=raised_name,
                correlation_id=correlation_id,
            )
        else:
            _record_message(
                finding=finding,
                message_type=AgentMessage.MessageType.CHALLENGE,
                payload={
                    "finding_id": str(finding.id),
                    "rationale": message_text,
                    "challenge_id": str(challenge.id),
                },
                actor=actor,
                actor_name=raised_name,
                correlation_id=correlation_id,
            )
    return challenge


def resolve_finding_challenge(
    *,
    challenge: FindingChallenge,
    actor,
    resolution: str,
    status: str = FindingChallenge.Status.RESOLVED,
) -> FindingChallenge:
    finding = challenge.finding
    if not (
        can_manage_findings(actor, finding.engagement)
        or can_review_findings(actor, finding.engagement)
    ):
        raise PermissionDenied("You may not resolve finding challenges.")
    if status not in (FindingChallenge.Status.RESOLVED, FindingChallenge.Status.REJECTED):
        raise ValidationError({"status": "Status must be RESOLVED or REJECTED."})
    resolution_text = (resolution or "").strip()
    if not resolution_text:
        raise ValidationError({"resolution": "A resolution rationale is required."})
    if challenge.status != FindingChallenge.Status.OPEN:
        raise ValidationError(
            {"status": f"Challenge is already {challenge.status}."}
        )
    correlation_id = str(uuid.uuid4())
    now = timezone.now()
    with transaction.atomic():
        challenge.status = status
        challenge.resolution = resolution_text
        challenge.resolved_by = (
            actor if getattr(actor, "is_authenticated", False) else None
        )
        challenge.resolved_by_name = _actor_name(actor)
        challenge.resolved_at = now
        challenge.save(
            update_fields=[
                "status",
                "resolution",
                "resolved_by",
                "resolved_by_name",
                "resolved_at",
            ]
        )
        summary = f"{status.title()} challenge on finding '{finding.title}'."
        record_audit_event(
            engagement=finding.engagement,
            actor=actor,
            action=EngagementAuditEvent.Action.FINDING_CHALLENGE_RESOLVED,
            target_type="finding",
            target_id=str(finding.id),
            summary=summary,
            details={
                "challenge_id": str(challenge.id),
                "status": status,
                "resolution": resolution_text,
            },
            rationale=resolution_text,
            correlation_id=correlation_id,
        )
        record_event(
            engagement=finding.engagement,
            event_type="finding.challenge_resolved",
            actor=actor,
            payload={
                "finding_id": str(finding.id),
                "challenge_id": str(challenge.id),
                "status": status,
                "resolution": resolution_text,
                "summary": summary,
            },
            correlation_id=correlation_id,
            finding_id=finding.id,
        )
        _record_message(
            finding=finding,
            message_type=AgentMessage.MessageType.DECISION,
            payload={
                "decision": f"Challenge {status.lower()}",
                "rationale": resolution_text,
                "finding_id": str(finding.id),
                "challenge_id": str(challenge.id),
            },
            actor=actor,
            correlation_id=correlation_id,
        )
    return challenge
