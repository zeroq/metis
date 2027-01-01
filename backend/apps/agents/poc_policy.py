"""Deterministic PoC result policy, escalation, and human acceptance (#87).

A confirmed finding is only settled by a recorded ``PASSED`` reproducible PoC,
or by an explicit human acceptance of a non-passing result. ``FAILED`` and
``INCONCLUSIVE`` results block completion and create an action-bound
``HUMAN_ATTENTION`` approval request instead of silently counting as settled.
"""

from __future__ import annotations

import uuid

from apps.approvals.models import ApprovalRequest
from apps.engagements.audit import record_audit_event
from apps.engagements.models import EngagementAuditEvent
from apps.events.sanitize import sanitize_data, sanitize_text
from apps.events.services import record_event
from django.db import transaction
from django.utils import timezone

PASSING_POC_RESULTS = frozenset({"PASSED"})
NON_PASSING_POC_RESULTS = frozenset({"FAILED", "INCONCLUSIVE"})


def poc_result_from_record(poc: dict) -> str:
    return str(poc.get("test_result") or poc.get("result") or "").upper().strip()


def _uuid_or_none(value):
    try:
        return str(uuid.UUID(str(value))) if value else None
    except (TypeError, ValueError, AttributeError):
        return None


def _poc_record_matches_acceptance(poc: dict, acceptance: dict) -> bool:
    poc_run = str(poc.get("agent_run_id") or "")
    poc_evidence = str(poc.get("evidence_id") or "")
    accepted_run = str(acceptance.get("agent_run_id") or "")
    accepted_evidence = str(acceptance.get("evidence_id") or "")
    if not (poc_run or poc_evidence):
        return False
    if accepted_run and accepted_run != poc_run:
        return False
    if accepted_evidence and accepted_evidence != poc_evidence:
        return False
    if not (
        (accepted_run and accepted_run == poc_run)
        or (accepted_evidence and accepted_evidence == poc_evidence)
    ):
        return False
    accepted_result = str(acceptance.get("test_result") or "").upper()
    current_result = poc_result_from_record(poc)
    return not (
        accepted_result and current_result and accepted_result != current_result
    )


def poc_acceptance_for(finding, poc: dict) -> dict | None:
    """Return the explicit acceptance bound to this exact PoC record, if any."""
    metadata = finding.metadata if isinstance(finding.metadata, dict) else {}
    acceptance = metadata.get("poc_acceptance")
    if not isinstance(acceptance, dict):
        return None
    if str(acceptance.get("decision") or "").upper() != "APPROVED":
        return None
    if not _poc_record_matches_acceptance(poc, acceptance):
        return None
    return acceptance


def _escalation_payload(finding, poc: dict) -> tuple[str, dict, dict]:
    result = poc_result_from_record(poc) or "UNKNOWN"
    rationale = sanitize_text(
        str(poc.get("rationale") or "No rationale was recorded."),
        max_length=1200,
    )
    reason = sanitize_text(
        f"Finding '{finding.title}' has a {result} reproducible PoC and requires "
        "either a passing rerun or explicit human acceptance.",
        max_length=500,
    )
    proposed_action = sanitize_data(
        {
            "finding_id": str(finding.id),
            "poc_result": result,
            "evidence_id": str(poc.get("evidence_id") or ""),
            "agent_run_id": str(poc.get("agent_run_id") or ""),
            "filename": str(poc.get("filename") or ""),
            "relative_path": str(poc.get("relative_path") or ""),
            "rationale": rationale,
        }
    )
    provenance = sanitize_data(
        {
            "source": "non_passing_poc",
            "finding_id": str(finding.id),
            "poc_result": result,
            "evidence_id": str(poc.get("evidence_id") or ""),
            "agent_run_id": str(poc.get("agent_run_id") or ""),
            "task_id": str(poc.get("task_id") or ""),
        }
    )
    return reason, proposed_action, provenance


def ensure_non_passing_poc_attention(
    *,
    engagement,
    finding,
    poc: dict,
    task=None,
    agent_run=None,
) -> ApprovalRequest | None:
    """Create the action-bound human-attention gate for a non-passing PoC once."""
    from apps.approvals import services as approval_services

    if poc_result_from_record(poc) not in NON_PASSING_POC_RESULTS:
        return None
    if poc_acceptance_for(finding, poc) is not None:
        return None
    reason, proposed_action, provenance = _escalation_payload(finding, poc)
    canonical_action = approval_services.canonical_attention_action(
        reason=reason, proposed_action=proposed_action
    )
    fingerprint = approval_services.action_fingerprint(canonical_action)
    if ApprovalRequest.objects.filter(
        engagement=engagement,
        action_type=ApprovalRequest.ActionType.HUMAN_ATTENTION,
        action_fingerprint=fingerprint,
    ).exists():
        return None
    return approval_services.request_human_attention(
        engagement=engagement,
        actor=None,
        task=task,
        agent_run=agent_run,
        reason=reason,
        rationale=(
            "A confirmed finding's reproducible PoC did not pass. Policy requires "
            "either a PASSED reproducible test or an explicit human decision to "
            "accept the non-passing result before the engagement can complete."
        ),
        proposed_action=proposed_action,
        provenance=provenance,
    )


def escalate_non_passing_pocs(*, engagement) -> dict:
    """Ensure every current non-passing PoC has an explicit human-attention gate."""
    from apps.agents.models import AgentRun, OrchestrationDecision
    from apps.findings.models import Finding
    from apps.tasks.models import Task

    created = 0
    approval_ids: list[str] = []
    findings = Finding.objects.filter(
        engagement=engagement,
        status__in=(Finding.Status.CONFIRMED, Finding.Status.NEEDS_HUMAN_REVIEW),
    ).order_by("created_at", "id")
    for finding in findings:
        metadata = finding.metadata if isinstance(finding.metadata, dict) else {}
        poc = metadata.get("poc")
        if not isinstance(poc, dict):
            continue
        result = poc_result_from_record(poc)
        if result not in NON_PASSING_POC_RESULTS:
            continue
        if poc_acceptance_for(finding, poc) is not None:
            continue

        task = None
        task_id = _uuid_or_none(poc.get("task_id"))
        if task_id:
            task = Task.objects.filter(pk=task_id, engagement=engagement).first()
            if task is not None and task.status == Task.Status.RUNNING:
                # Defer until the producing run finishes so the gate cannot
                # interrupt the run that is still writing its result.
                continue
        agent_run = None
        run_id = _uuid_or_none(poc.get("agent_run_id"))
        if run_id:
            agent_run = AgentRun.objects.filter(
                pk=run_id, engagement=engagement
            ).first()
            if agent_run is not None and agent_run.status == AgentRun.Status.RUNNING:
                continue
        approval = ensure_non_passing_poc_attention(
            engagement=engagement,
            finding=finding,
            poc=poc,
            task=task,
            agent_run=agent_run,
        )
        if approval is None:
            continue
        created += 1
        approval_ids.append(str(approval.id))
        decision_key = (
            "poc-attention:"
            f"{engagement.id}:{finding.id}:"
            f"{poc.get('evidence_id') or poc.get('agent_run_id') or result}"
        )[:200]
        OrchestrationDecision.objects.get_or_create(
            idempotency_key=decision_key,
            defaults={
                "engagement": engagement,
                "action": OrchestrationDecision.Action.APPROVAL_GATE_ENQUEUED,
                "rationale": sanitize_text(
                    f"Non-passing PoC result {result} for finding "
                    f"'{finding.title}' requires human acceptance or a passing rerun.",
                    max_length=2000,
                ),
                "details": sanitize_data(
                    {
                        "approval_id": str(approval.id),
                        "gate_type": "HUMAN_ATTENTION",
                        "source": "non_passing_poc",
                        "finding_id": str(finding.id),
                        "test_result": result,
                        "evidence_id": str(poc.get("evidence_id") or ""),
                        "agent_run_id": str(poc.get("agent_run_id") or ""),
                    }
                ),
                "task": task,
            },
        )
    return {"created": created, "approval_ids": sorted(set(approval_ids))}


def apply_non_passing_poc_acceptance(*, approval: ApprovalRequest, actor) -> bool:
    """Persist explicit human acceptance when a non-passing-PoC gate is approved."""
    from apps.findings.models import Finding

    if approval.action_type != ApprovalRequest.ActionType.HUMAN_ATTENTION:
        return False
    if approval.status != ApprovalRequest.Status.APPROVED:
        return False
    provenance = approval.provenance if isinstance(approval.provenance, dict) else {}
    if provenance.get("source") != "non_passing_poc":
        return False
    action = approval.action if isinstance(approval.action, dict) else {}
    proposed = action.get("proposed_action")
    if not isinstance(proposed, dict):
        proposed = {}
    finding_id = _uuid_or_none(
        provenance.get("finding_id") or proposed.get("finding_id")
    )
    if not finding_id:
        return False
    actor_name = (
        actor.get_username()
        if getattr(actor, "is_authenticated", False)
        else "system"
    )
    decision = getattr(approval, "decision", None)
    rationale = sanitize_text(
        str(
            getattr(decision, "rationale", "")
            or approval.rationale
            or "Human accepted the non-passing PoC result."
        ),
        max_length=2000,
    )
    accepted_result = str(
        provenance.get("poc_result") or proposed.get("poc_result") or ""
    ).upper()
    now = timezone.now()
    with transaction.atomic():
        finding = (
            Finding.objects.select_for_update()
            .filter(pk=finding_id, engagement_id=approval.engagement_id)
            .first()
        )
        if finding is None:
            return False
        metadata = dict(finding.metadata or {})
        metadata["poc_acceptance"] = sanitize_data(
            {
                "decision": "APPROVED",
                "approval_id": str(approval.id),
                "actor_name": actor_name,
                "rationale": rationale,
                "accepted_at": now.isoformat(),
                "agent_run_id": str(
                    provenance.get("agent_run_id")
                    or proposed.get("agent_run_id")
                    or ""
                ),
                "evidence_id": str(
                    provenance.get("evidence_id")
                    or proposed.get("evidence_id")
                    or ""
                ),
                "test_result": accepted_result,
            }
        )
        finding.metadata = sanitize_data(metadata)
        finding.save(update_fields=["metadata", "updated_at"])

    summary = (
        f"Human accepted non-passing PoC result {accepted_result or 'UNKNOWN'} "
        f"for finding '{finding.title}'."
    )
    record_audit_event(
        engagement=approval.engagement,
        actor=actor,
        action=EngagementAuditEvent.Action.FINDING_UPDATED,
        target_type="finding",
        target_id=str(finding.id),
        summary=summary,
        details={
            "poc_acceptance": finding.metadata.get("poc_acceptance"),
            "approval_id": str(approval.id),
        },
        rationale=rationale,
        correlation_id=str(uuid.uuid4()),
    )
    record_event(
        engagement=approval.engagement,
        event_type="finding.poc_accepted",
        actor=actor,
        payload={
            "finding_id": str(finding.id),
            "approval_id": str(approval.id),
            "test_result": accepted_result,
            "actor": actor_name,
            "rationale": rationale,
            "summary": summary,
        },
        finding_id=finding.id,
    )
    return True
