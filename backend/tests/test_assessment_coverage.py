"""Assessment coverage, completion criteria, and stall escalation tests (#50)."""

from datetime import timedelta

import pytest
from apps.agents import autonomy
from apps.agents.assessment_coverage import (
    assessment_coverage_summary,
    compute_assessment_coverage,
    sync_assessment_coverage,
)
from apps.agents.models import AssessmentCoverage, OrchestrationDecision
from apps.agents.recon_coverage import sync_recon_coverage
from apps.approvals import services as approval_services
from apps.approvals.models import ApprovalRequest
from apps.engagements import services as engagement_services
from apps.engagements.models import (
    Engagement,
    EngagementAuditEvent,
    EngagementMembership,
    ScopeRule,
)
from apps.events.models import Event
from apps.findings.models import Finding, FindingChallenge
from apps.tasks.models import Task
from django.contrib.auth import get_user_model
from django.utils import timezone
from rest_framework.exceptions import ValidationError
from rest_framework.test import APIClient

User = get_user_model()
pytestmark = pytest.mark.django_db


@pytest.fixture
def lead():
    return User.objects.create_user(username="coverage50-lead", password="pw")


def _active_engagement(lead, slug="assessment-validation"):
    eng = Engagement.objects.create(
        slug=slug,
        name="Assessment Validation",
        status=Engagement.Status.DRAFT,
        allowed_tools=["httpx"],
        created_by=lead,
    )
    ScopeRule.objects.create(
        engagement=eng,
        rule_type=ScopeRule.RuleType.ALLOW,
        target_kind=ScopeRule.TargetKind.URL_PREFIX,
        pattern="http://192.0.2.10:3000",
        added_by=lead,
    )
    engagement_services.update_engagement(
        engagement=eng, actor=lead, changes={"status": Engagement.Status.ACTIVE}
    )
    eng.refresh_from_db()
    return eng


def _complete_recon(eng, lead=None):
    """Drive kickoff recon + observation follow-up + endpoint test to coverage."""
    from tests.observation_helpers import create_observation_event

    recon_task = Task.objects.get(engagement=eng, assigned_agent="recon-agent")
    recon_task.status = Task.Status.COMPLETED
    recon_task.save(update_fields=["status", "updated_at"])
    sync_recon_coverage(engagement=eng)

    create_observation_event(
        engagement=eng,
        observation={
            "summary": "Live web endpoint found",
            "url": "http://192.0.2.10:3000/",
            "status_code": 200,
            "title": "Acme Portal",
        },
        summary="Live web endpoint found",
        task=recon_task,
    )
    autonomy.process_observation_events(engagement=eng)
    follow_up = Task.objects.get(engagement=eng, assigned_agent="web-testing-agent")
    follow_up.status = Task.Status.COMPLETED
    follow_up.save(update_fields=["status", "updated_at"])
    sync_recon_coverage(engagement=eng)
    return recon_task, follow_up


def test_activation_through_coverage_reaches_completion_only_when_ready(lead, metis_repos):
    eng = _active_engagement(lead)
    summary = sync_assessment_coverage(eng)
    assert summary["completion"]["can_complete"] is False
    assert summary["categories"]["recon"]["status"] in {"IN_PROGRESS", "PENDING"}
    assert any("Scope unit" in item for item in summary["completion"]["blocking_reasons"])

    # Even after recon task finishes, discovered endpoint work still blocks.
    recon_task = Task.objects.get(engagement=eng, assigned_agent="recon-agent")
    recon_task.status = Task.Status.COMPLETED
    recon_task.save(update_fields=["status", "updated_at"])
    sync_recon_coverage(engagement=eng)
    from tests.observation_helpers import create_observation_event

    create_observation_event(
        engagement=eng,
        observation={
            "summary": "Live web endpoint found",
            "url": "http://192.0.2.10:3000/",
            "status_code": 200,
        },
        summary="Live web endpoint found",
        task=recon_task,
    )
    autonomy.process_observation_events(engagement=eng)
    sync_assessment_coverage(eng)
    mid = compute_assessment_coverage(eng)
    assert mid["completion"]["can_complete"] is False
    assert mid["endpoints"]["total"] == 1
    assert mid["endpoints"]["items"][0]["status"] == "IN_PROGRESS"
    assert any("Endpoint" in reason for reason in mid["completion"]["blocking_reasons"])

    follow_up = Task.objects.get(engagement=eng, assigned_agent="web-testing-agent")
    follow_up.status = Task.Status.COMPLETED
    follow_up.save(update_fields=["status", "updated_at"])
    sync_recon_coverage(engagement=eng)

    ready = compute_assessment_coverage(eng)
    assert ready["completion"]["can_complete"] is True, ready["completion"]["blocking_reasons"]
    assert ready["categories"]["recon"]["status"] == "COMPLETED"
    assert ready["categories"]["web"]["status"] == "COMPLETED"
    # Categories with no applicable findings work are explicitly not applicable.
    assert ready["categories"]["validation"]["status"] == "NOT_APPLICABLE"

    result = autonomy.process_engagement_workflow(engagement=eng)
    assert result["assessment_coverage"]["completion"]["is_complete"] is True
    eng.refresh_from_db()
    assert eng.status == Engagement.Status.COMPLETED
    assert AssessmentCoverage.objects.get(engagement=eng).is_complete is True
    assert OrchestrationDecision.objects.filter(
        engagement=eng,
        action=OrchestrationDecision.Action.ASSESSMENT_COMPLETED,
    ).exists()
    assert EngagementAuditEvent.objects.filter(
        engagement=eng,
        action=EngagementAuditEvent.Action.ASSESSMENT_COMPLETED,
    ).exists()
    assert Event.objects.filter(engagement=eng, event_type="assessment.completed").exists()


def test_completion_rejects_pending_gate_and_manual_incomplete_completion(lead, metis_repos):
    eng = _active_engagement(lead)
    _complete_recon(eng)
    assert compute_assessment_coverage(eng)["completion"]["can_complete"] is True

    approval = approval_services.request_human_attention(
        engagement=eng,
        actor=None,
        reason="Ambiguous scope question needs an operator decision.",
    )
    blocked = compute_assessment_coverage(eng)
    assert blocked["completion"]["can_complete"] is False
    assert any(item["kind"] == "PENDING_GATE" for item in blocked["completion"]["blocking_items"])

    # Autonomous workflow must never mark COMPLETED with a pending gate.
    autonomy.process_engagement_workflow(engagement=eng)
    eng.refresh_from_db()
    assert eng.status == Engagement.Status.ACTIVE

    # Manual completion attempt is also rejected with an explanation.
    with pytest.raises(ValidationError) as excinfo:
        engagement_services.update_engagement(
            engagement=eng,
            actor=lead,
            changes={"status": Engagement.Status.COMPLETED},
        )
    assert "cannot be marked COMPLETED" in str(excinfo.value)

    # Resolving the gate unblocks deterministic completion.
    approval.status = ApprovalRequest.Status.APPROVED
    approval.decided_at = timezone.now()
    approval.save(update_fields=["status", "decided_at", "updated_at"])
    autonomy.process_engagement_workflow(engagement=eng)
    eng.refresh_from_db()
    assert eng.status == Engagement.Status.COMPLETED


def test_candidate_findings_and_pocs_must_be_settled(lead, metis_repos):
    eng = _active_engagement(lead)
    _complete_recon(eng)

    finding = Finding.objects.create(
        engagement=eng,
        title="SQL injection in login",
        status=Finding.Status.NEW,
    )
    snapshot = compute_assessment_coverage(eng)
    assert snapshot["completion"]["can_complete"] is False
    assert snapshot["categories"]["validation"]["status"] in {"IN_PROGRESS", "BLOCKED"}
    assert any(
        item["kind"] == "FINDING_UNRESOLVED" for item in snapshot["completion"]["blocking_items"]
    )

    # Open challenge also blocks resolving candidate findings.
    finding.status = Finding.Status.CONFIRMED
    finding.save(update_fields=["status", "updated_at"])
    challenge = FindingChallenge.objects.create(
        engagement=eng,
        finding=finding,
        kind=FindingChallenge.Kind.EVIDENCE_REQUEST,
        message="Provide reproduction evidence.",
    )
    snapshot = compute_assessment_coverage(eng)
    assert snapshot["completion"]["can_complete"] is False
    assert snapshot["categories"]["poc"]["applicable"] is True
    assert any(item["kind"] == "POC_UNSETTLED" for item in snapshot["completion"]["blocking_items"])
    challenge.status = FindingChallenge.Status.RESOLVED
    challenge.resolved_at = timezone.now()
    challenge.save(update_fields=["status", "resolved_at"])

    poc_task = Task.objects.create(
        engagement=eng,
        title="Create reproducible PoC",
        assigned_agent="validation-agent",
        status=Task.Status.COMPLETED,
        metadata={
            "source": "confirmed_finding_poc",
            "poc_for_finding_id": str(finding.id),
            "finding_id": str(finding.id),
        },
    )
    # A completed PoC task without a recorded PASSED result is not settled.
    snapshot = compute_assessment_coverage(eng)
    assert snapshot["pocs"]["settled"] == 0, poc_task
    assert snapshot["categories"]["poc"]["status"] == "BLOCKED"
    assert snapshot["completion"]["can_complete"] is False
    assert any(
        item["kind"] == "POC_UNSETTLED" and "without a recorded PASSED result" in item["message"]
        for item in snapshot["completion"]["blocking_items"]
    )

    finding.metadata = {
        "poc": {
            "result": "PASSED",
            "rationale": "Controlled rerun reproduced the issue.",
            "agent_run_id": "poc-run-1",
        }
    }
    finding.save(update_fields=["metadata", "updated_at"])
    snapshot = compute_assessment_coverage(eng)
    assert snapshot["pocs"]["settled"] == 1, poc_task
    assert snapshot["completion"]["can_complete"] is True, snapshot["completion"]
    autonomy.process_engagement_workflow(engagement=eng)
    eng.refresh_from_db()
    assert eng.status == Engagement.Status.COMPLETED


def test_non_passing_poc_blocks_completion_escalates_and_acceptance_unblocks(
    lead, metis_repos
):
    eng = _active_engagement(lead)
    _complete_recon(eng)
    finding = Finding.objects.create(
        engagement=eng,
        title="Truncated response exposes file",
        status=Finding.Status.CONFIRMED,
        metadata={
            "poc": {
                "result": "INCONCLUSIVE",
                "rationale": "IncompleteRead on malformed Content-Length.",
                "evidence_id": "poc-evidence-1",
                "agent_run_id": "poc-run-1",
                "task_id": "placeholder",
            }
        },
    )
    poc_task = Task.objects.create(
        engagement=eng,
        title="Create reproducible PoC",
        assigned_agent="validation-agent",
        status=Task.Status.COMPLETED,
        metadata={
            "source": "confirmed_finding_poc",
            "poc_for_finding_id": str(finding.id),
            "finding_id": str(finding.id),
        },
    )
    poc = dict(finding.metadata["poc"])
    poc["task_id"] = str(poc_task.id)
    finding.metadata = {"poc": poc}
    finding.save(update_fields=["metadata", "updated_at"])

    snapshot = compute_assessment_coverage(eng)
    assert snapshot["completion"]["can_complete"] is False
    assert snapshot["categories"]["poc"]["status"] == "BLOCKED"
    poc_row = next(
        item for item in snapshot["pocs"]["items"] if item["finding_id"] == str(finding.id)
    )
    assert poc_row["status"] == "BLOCKED"
    assert "requires a passing rerun or explicit human acceptance" in poc_row["reason"]
    assert any(
        item["kind"] == "POC_UNSETTLED" and "INCONCLUSIVE" in item["message"]
        for item in snapshot["completion"]["blocking_items"]
    )

    first = autonomy.process_engagement_workflow(engagement=eng)
    assert first["poc_escalations"]["created"] == 1
    approval = ApprovalRequest.objects.get(
        engagement=eng,
        action_type=ApprovalRequest.ActionType.HUMAN_ATTENTION,
        provenance__source="non_passing_poc",
    )
    assert approval.status == ApprovalRequest.Status.PENDING
    assert approval.provenance["finding_id"] == str(finding.id)
    assert approval.provenance["poc_result"] == "INCONCLUSIVE"
    assert approval.action["proposed_action"]["evidence_id"] == "poc-evidence-1"
    assert approval.task_id == poc_task.id

    second = autonomy.process_engagement_workflow(engagement=eng)
    assert second["poc_escalations"]["created"] == 0
    assert (
        ApprovalRequest.objects.filter(
            engagement=eng,
            action_type=ApprovalRequest.ActionType.HUMAN_ATTENTION,
            provenance__source="non_passing_poc",
        ).count()
        == 1
    )
    blocked = compute_assessment_coverage(eng)
    assert blocked["completion"]["can_complete"] is False
    assert any(
        item["kind"] == "PENDING_GATE"
        and item["id"] == str(approval.id)
        for item in blocked["completion"]["blocking_items"]
    )
    eng.refresh_from_db()
    assert eng.status == Engagement.Status.ACTIVE

    from apps.approvals.models import ApprovalDecision

    approval_services.decide_approval_request(
        approval_request=approval,
        actor=lead,
        decision=ApprovalDecision.Decision.APPROVED,
        rationale="Accepted after manually confirming the truncated response exposure.",
    )
    finding.refresh_from_db()
    acceptance = finding.metadata["poc_acceptance"]
    assert acceptance["approval_id"] == str(approval.id)
    assert acceptance["evidence_id"] == "poc-evidence-1"
    assert acceptance["test_result"] == "INCONCLUSIVE"

    accepted = compute_assessment_coverage(eng)
    assert accepted["completion"]["can_complete"] is True, accepted["completion"]
    assert accepted["categories"]["poc"]["status"] == "COMPLETED"
    assert accepted["pocs"]["settled"] == 1
    row = next(
        item for item in accepted["pocs"]["items"] if item["finding_id"] == str(finding.id)
    )
    assert row["status"] == "SKIPPED"
    assert "explicitly accepted by" in row["reason"]
    assert Event.objects.filter(
        engagement=eng, event_type="finding.poc_accepted", finding_id=finding.id
    ).exists()

    autonomy.process_engagement_workflow(engagement=eng)
    eng.refresh_from_db()
    assert eng.status == Engagement.Status.COMPLETED


def test_stalled_failed_task_escalates_once_and_unrelated_branch_continues(lead, metis_repos):
    eng = _active_engagement(lead)
    failed = Task.objects.create(
        engagement=eng,
        title="Failing probe",
        assigned_agent="web-testing-agent",
        status=Task.Status.FAILED,
        attempt_count=3,
        max_retries=2,
    )
    unrelated = Task.objects.create(
        engagement=eng,
        title="Independent healthy branch",
        assigned_agent="api-testing-agent",
        status=Task.Status.QUEUED,
    )

    first = autonomy.process_engagement_workflow(engagement=eng)
    assert first["stalls"]["escalated"] >= 1
    assert "TASK_FAILED_EXHAUSTED" in first["stalls"]["kinds"]
    approval = ApprovalRequest.objects.get(
        engagement=eng,
        action_type=ApprovalRequest.ActionType.HUMAN_ATTENTION,
        task=failed,
    )
    assert approval.status == ApprovalRequest.Status.PENDING
    assert approval.provenance["source"] == "assessment_stall"
    assert (
        OrchestrationDecision.objects.filter(
            engagement=eng,
            action=OrchestrationDecision.Action.STALL_ESCALATED,
        ).count()
        == 1
    )
    assert (
        EngagementAuditEvent.objects.filter(
            engagement=eng,
            action=EngagementAuditEvent.Action.STALL_ESCALATED,
        ).count()
        == 1
    )
    assert (
        Event.objects.filter(engagement=eng, event_type="assessment.stall_escalated").count() == 1
    )

    # Unrelated work was not paused or cancelled by the branch escalation.
    unrelated.refresh_from_db()
    assert unrelated.status == Task.Status.QUEUED

    second = autonomy.process_engagement_workflow(engagement=eng)
    assert second["stalls"]["escalated"] == 0
    assert (
        ApprovalRequest.objects.filter(
            engagement=eng,
            action_type=ApprovalRequest.ActionType.HUMAN_ATTENTION,
            task=failed,
        ).count()
        == 1
    )
    assert (
        OrchestrationDecision.objects.filter(
            engagement=eng,
            action=OrchestrationDecision.Action.STALL_ESCALATED,
        ).count()
        == 1
    )


def test_dead_dependency_dead_approval_and_no_progress_are_detected(lead, metis_repos):
    eng = _active_engagement(lead)
    failed = Task.objects.create(
        engagement=eng,
        title="Failed prerequisite",
        assigned_agent="recon-agent",
        status=Task.Status.CANCELLED,
        metadata={"skipped": True, "skip_reason": "Explicitly skipped by scope."},
    )
    dependent = Task.objects.create(
        engagement=eng,
        title="Blocked dependent",
        assigned_agent="web-testing-agent",
        status=Task.Status.QUEUED,
    )
    dependent.depends_on.add(failed)
    dead_wait = Task.objects.create(
        engagement=eng,
        title="Waiting on vanished gate",
        assigned_agent="api-testing-agent",
        status=Task.Status.WAITING_FOR_APPROVAL,
    )
    Task.objects.create(
        engagement=eng,
        title="Queued but no progress",
        assigned_agent="recon-agent",
        status=Task.Status.QUEUED,
    )
    result = autonomy.process_engagement_workflow(engagement=eng)
    assert {"DEAD_DEPENDENCY", "DEAD_APPROVAL_WAIT"}.issubset(set(result["stalls"]["kinds"]))
    assert ApprovalRequest.objects.filter(
        engagement=eng,
        action_type=ApprovalRequest.ActionType.HUMAN_ATTENTION,
        task=dependent,
    ).exists()
    assert ApprovalRequest.objects.filter(
        engagement=eng,
        action_type=ApprovalRequest.ActionType.HUMAN_ATTENTION,
        task=dead_wait,
    ).exists()

    # Repeated sweeps are idempotent and do not fan out duplicate escalations.
    count = ApprovalRequest.objects.filter(engagement=eng).count()
    autonomy.process_engagement_workflow(engagement=eng)
    assert ApprovalRequest.objects.filter(engagement=eng).count() == count


def test_no_progress_window_escalates_explicitly(lead, metis_repos):
    eng = Engagement.objects.create(
        slug="no-progress",
        name="No Progress",
        status=Engagement.Status.ACTIVE,
        created_by=lead,
        completion_policy={
            "stall_no_progress_seconds": 60,
        },
    )
    stale = Task.objects.create(
        engagement=eng,
        title="Queued but idle",
        assigned_agent="recon-agent",
        status=Task.Status.QUEUED,
    )
    Task.objects.filter(pk=stale.pk).update(updated_at=timezone.now() - timedelta(hours=2))
    result = autonomy.process_engagement_workflow(engagement=eng)
    assert "NO_PROGRESS" in result["stalls"]["kinds"]
    approval = ApprovalRequest.objects.get(
        engagement=eng,
        action_type=ApprovalRequest.ActionType.HUMAN_ATTENTION,
        provenance__kind="NO_PROGRESS",
    )
    assert approval.status == ApprovalRequest.Status.PENDING
    assert "No durable progress" in approval.action["reason"]
    stale.refresh_from_db()
    assert stale.status == Task.Status.QUEUED
    count = ApprovalRequest.objects.filter(engagement=eng).count()
    autonomy.process_engagement_workflow(engagement=eng)
    assert ApprovalRequest.objects.filter(engagement=eng).count() == count


def test_completion_policy_is_validated_and_configurable(lead, metis_repos):
    eng = _active_engagement(lead)
    _complete_recon(eng)
    # Relaxing endpoint/category criteria permits completion with no other work.
    eng.completion_policy = {
        "required_categories": ["recon"],
        "require_endpoint_tests": False,
        "auto_complete": False,
    }
    eng.save(update_fields=["completion_policy"])
    snapshot = compute_assessment_coverage(eng)
    assert snapshot["completion"]["can_complete"] is True
    assert snapshot["completion"]["auto_complete"] is False
    autonomy.process_engagement_workflow(engagement=eng)
    eng.refresh_from_db()
    assert eng.status == Engagement.Status.ACTIVE  # auto_complete disabled

    for bad in (
        {"unknown_key": True},
        {"required_categories": ["graphql"]},
        {"require_endpoint_tests": "yes"},
        {"require_evidence_review_resolved": "yes"},
        {"stall_no_progress_seconds": 10},
        {"max_failed_attempts": 99},
    ):
        with pytest.raises(ValidationError):
            engagement_services.update_engagement(
                engagement=eng,
                actor=lead,
                changes={"completion_policy": bad},
            )


def test_unreviewed_sensitive_evidence_blocks_completion_until_resolved(
    lead, metis_repos
):
    from apps.evidence import services as evidence_services
    from apps.evidence.models import EvidenceArtifact
    from apps.evidence.storage import LocalEvidenceStorage

    eng = _active_engagement(lead)
    _complete_recon(eng)
    storage = LocalEvidenceStorage(base_dir=metis_repos["evidence"])
    artifact = evidence_services.create_evidence_artifact(
        engagement=eng,
        text="Exposed contact jane.doe@example.test",
        media_type="text/plain; charset=utf-8",
        classification=EvidenceArtifact.Classification.SENSITIVE,
        storage=storage,
    )
    assert artifact.requires_review is True

    snapshot = compute_assessment_coverage(eng)
    assert snapshot["completion"]["can_complete"] is False
    assert snapshot["completion"]["criteria"]["require_evidence_review_resolved"] is True
    assert snapshot["evidence_review"]["pending_count"] == 1
    assert snapshot["evidence_review"]["pending_artifacts"][0]["id"] == str(artifact.id)
    assert any(
        item["kind"] == "EVIDENCE_REVIEW_PENDING"
        and item["id"] == str(artifact.id)
        for item in snapshot["completion"]["blocking_items"]
    )

    autonomy.process_engagement_workflow(engagement=eng)
    eng.refresh_from_db()
    assert eng.status == Engagement.Status.ACTIVE
    with pytest.raises(ValidationError) as excinfo:
        engagement_services.update_engagement(
            engagement=eng,
            actor=lead,
            changes={"status": Engagement.Status.COMPLETED},
        )
    assert "sensitive-data review" in str(excinfo.value)

    evidence_services.review_artifact_findings(
        artifact=artifact,
        actor=lead,
        decision="ACKNOWLEDGED",
        rationale="Reviewed synthetic test data.",
    )
    resolved = compute_assessment_coverage(eng)
    assert resolved["completion"]["can_complete"] is True, resolved["completion"][
        "blocking_reasons"
    ]
    assert resolved["evidence_review"]["pending_count"] == 0
    autonomy.process_engagement_workflow(engagement=eng)
    eng.refresh_from_db()
    assert eng.status == Engagement.Status.COMPLETED


def test_assessment_coverage_api_explains_remaining_work_and_is_scoped(lead, metis_repos):
    eng = _active_engagement(lead)
    EngagementMembership.objects.create(engagement=eng, user=lead, role="LEAD")
    outsider = User.objects.create_user(username="coverage50-outsider", password="pw")
    client = APIClient()
    client.force_authenticate(user=lead)
    response = client.get(f"/api/engagements/{eng.slug}/assessment/coverage/")
    assert response.status_code == 200, response.data
    assert response.data["engagement"] == eng.slug
    assert response.data["completion"]["can_complete"] is False
    assert response.data["categories"]["recon"]["status"] in {"IN_PROGRESS", "PENDING"}
    assert response.data["scope"]["approved_units"] == 1
    # Alias route exposes the same explanation.
    alias = client.get(f"/api/engagements/{eng.slug}/coverage/")
    assert alias.status_code == 200
    assert alias.data["scope"]["approved_units"] == 1

    client.force_authenticate(user=outsider)
    assert client.get(f"/api/engagements/{eng.slug}/assessment/coverage/").status_code == 404

    summary = assessment_coverage_summary(eng)
    assert summary["completion"]["blocking_reasons"]
    assert AssessmentCoverage.objects.filter(engagement=eng).exists()


def test_activation_through_recon_discovery_validation_reviewer_poc_to_completion(
    lead, metis_repos
):
    """End-to-end completion gate: no stage may be skipped or assumed."""
    import uuid

    from apps.agents.models import AgentRun
    from apps.evidence.services import (
        create_agent_output_artifact,
        create_evidence_artifact,
    )
    from apps.executions.models import ToolInvocation
    from apps.targets.models import Endpoint, Target
    from tests.observation_helpers import create_observation_event

    eng = _active_engagement(lead, slug="full-assessment-loop")
    recon_task = Task.objects.get(engagement=eng, assigned_agent="recon-agent")
    recon_task.status = Task.Status.COMPLETED
    recon_task.save(update_fields=["status", "updated_at"])
    sync_recon_coverage(engagement=eng)

    create_observation_event(
        engagement=eng,
        observation={
            "summary": "Login API discovered",
            "url": "http://192.0.2.10:3000/rest/user/login",
            "status_code": 200,
        },
        summary="Login API discovered",
        task=recon_task,
    )
    observed = autonomy.process_observation_events(engagement=eng)
    assert len(observed["follow_up_task_ids"]) == 1
    follow_up = Task.objects.get(pk=observed["follow_up_task_ids"][0])
    assert follow_up.assigned_agent.endswith("-testing-agent")
    follow_up.status = Task.Status.COMPLETED
    follow_up.save(update_fields=["status", "updated_at"])
    target = Target.objects.get(engagement=eng)
    endpoint = Endpoint.objects.get(engagement=eng)

    discovery_run = AgentRun.objects.create(
        engagement=eng,
        task=follow_up,
        agent_id=follow_up.assigned_agent,
        status=AgentRun.Status.COMPLETED,
        correlation_id=uuid.uuid4(),
    )
    findings = autonomy.publish_run_findings(
        run=discovery_run,
        output={
            "evidence_refs": ["evidence/discovery.bin"],
            "tool_invocation_ids": ["inv-discovery"],
            "structured_output": {
                "summary": "Discovered SQL injection candidate",
                "proposed_findings": [
                    {
                        "title": "SQL injection in login",
                        "description": "Login endpoint accepts SQL metacharacters.",
                        "severity": "HIGH",
                        "confidence": "MEDIUM",
                        "url": "http://192.0.2.10:3000/rest/user/login",
                    }
                ],
            },
        },
    )
    assert len(findings) == 1
    finding = findings[0]
    assert finding.status == Finding.Status.NEW
    create_evidence_artifact(
        engagement=eng,
        text='{"reproduced":true}',
        media_type="application/json",
        artifact_type="TOOL_OUTPUT",
        finding_id=finding.id,
        task_id=follow_up.id,
        endpoint_id=endpoint.id,
        target_id=target.id,
    )

    # Validation handoff.
    autonomy.process_finding_events(engagement=eng)
    validation_task = Task.objects.get(
        engagement=eng,
        assigned_agent="validation-agent",
        metadata__validation_for_finding_id=str(finding.id),
    )
    validation_run = AgentRun.objects.create(
        engagement=eng,
        task=validation_task,
        agent_id="validation-agent",
        status=AgentRun.Status.COMPLETED,
        correlation_id=uuid.uuid4(),
    )
    create_agent_output_artifact(
        engagement=eng,
        agent_run_id=validation_run.id,
        content='{"validation":"reproduced"}',
        stream_label="structured_output",
        task_id=validation_task.id,
        finding_id=finding.id,
    )
    autonomy.ingest_run_results(
        run=validation_run,
        output={
            "evidence_refs": ["evidence/validation.bin"],
            "tool_invocation_ids": ["inv-validation"],
            "structured_output": {
                "summary": "Independent validation reproduced the issue",
                "validation_result": {
                    "result": "CONFIRMED",
                    "rationale": "Tool-backed reproduction confirmed.",
                },
            },
        },
    )
    validation_task.status = Task.Status.COMPLETED
    validation_task.save(update_fields=["status", "updated_at"])

    # Reviewer handoff and confirmation.
    autonomy.process_finding_events(engagement=eng)
    review_task = Task.objects.get(
        engagement=eng,
        assigned_agent="reviewer-agent",
        metadata__review_for_finding_id=str(finding.id),
    )
    review_run = AgentRun.objects.create(
        engagement=eng,
        task=review_task,
        agent_id="reviewer-agent",
        status=AgentRun.Status.COMPLETED,
        correlation_id=uuid.uuid4(),
    )
    autonomy.ingest_run_results(
        run=review_run,
        output={
            "evidence_refs": ["evidence/validation.bin"],
            "structured_output": {
                "summary": "Reviewed and confirmed",
                "review_result": {
                    "result": "CONFIRMED",
                    "rationale": "Challenge checks passed with evidence.",
                },
            },
        },
    )
    review_task.status = Task.Status.COMPLETED
    review_task.save(update_fields=["status", "updated_at"])
    finding.refresh_from_db()
    assert finding.status == Finding.Status.CONFIRMED

    # Confirmed finding must schedule and settle a reproducible PoC.
    autonomy.process_finding_events(engagement=eng)
    poc_task = Task.objects.get(
        engagement=eng,
        idempotency_key=f"poc:{eng.id}:{finding.id}",
    )
    pre_poc = compute_assessment_coverage(eng)
    assert pre_poc["completion"]["can_complete"] is False
    assert any(item["kind"] == "POC_UNSETTLED" for item in pre_poc["completion"]["blocking_items"])

    poc_run = AgentRun.objects.create(
        engagement=eng,
        task=poc_task,
        agent_id="validation-agent",
        status=AgentRun.Status.COMPLETED,
        correlation_id=uuid.uuid4(),
    )
    invocation = ToolInvocation.objects.create(
        engagement=eng,
        tool_id="httpx",
        status=ToolInvocation.Status.SUCCEEDED,
        task_id=poc_task.id,
        finding_id=finding.id,
        endpoint_id=endpoint.id,
        target_id=target.id,
        agent_run_id=poc_run.id,
        exit_code=0,
    )
    autonomy.ingest_run_results(
        run=poc_run,
        output={
            "summary": "Generated reproducible PoC test.",
            "evidence_refs": ["evidence/poc-run.bin"],
            "tool_invocation_ids": [str(invocation.id)],
            "structured_output": {
                "summary": "Reproducible PoC generated.",
                "poc_test": {
                    "source": "print('reproduced')",
                    "filename": "poc_test.py",
                    "language": "python",
                    "prerequisites": ["Authorized test account"],
                    "steps": ["Run against the approved endpoint"],
                    "expected_result": "Injection reproduces",
                },
                "test_result": {
                    "result": "PASSED",
                    "rationale": "Controlled httpx run reproduced the issue.",
                },
            },
        },
    )
    poc_task.status = Task.Status.COMPLETED
    poc_task.save(update_fields=["status", "updated_at"])
    finding.refresh_from_db()
    assert finding.metadata["poc"]["result"] == "PASSED"
    sync_recon_coverage(engagement=eng)

    ready = compute_assessment_coverage(eng)
    assert ready["completion"]["can_complete"] is True, ready["completion"]["blocking_reasons"]
    assert ready["categories"]["validation"]["status"] == "COMPLETED"
    assert ready["categories"]["poc"]["status"] == "COMPLETED"
    assert ready["pocs"]["settled"] == 1

    result = autonomy.process_engagement_workflow(engagement=eng)
    assert result["assessment_coverage"]["completion"]["is_complete"] is True
    eng.refresh_from_db()
    assert eng.status == Engagement.Status.COMPLETED
    assert Event.objects.filter(engagement=eng, event_type="assessment.completed").count() == 1


def test_unprocessed_target_and_open_agent_question_are_explained(lead, metis_repos):
    from apps.agents.models import AgentMessage
    from apps.targets.models import Target

    eng = _active_engagement(lead)
    target = Target.objects.create(
        engagement=eng,
        kind=Target.Kind.IP,
        identifier="198.51.100.7",
        discovery_source="test",
    )
    message = AgentMessage.objects.create(
        engagement=eng,
        message_type=AgentMessage.MessageType.QUESTION,
        sender_type=AgentMessage.SenderType.AGENT,
        sender_name="api-testing-agent",
        payload={"summary": "Should the deprecated admin API be tested?"},
    )
    snapshot = compute_assessment_coverage(eng)
    assert snapshot["completion"]["can_complete"] is False
    assert any(
        item["kind"] == "TARGET_UNPROCESSED" and item["id"] == str(target.id)
        for item in snapshot["completion"]["blocking_items"]
    )
    assert any(
        item["kind"] == "OPEN_AGENT_QUESTION" and item["id"] == str(message.id)
        for item in snapshot["unresolved_evidence_questions"]
    )
    AgentMessage.objects.create(
        engagement=eng,
        message_type=AgentMessage.MessageType.DECISION,
        parent_message=message,
        sender_type=AgentMessage.SenderType.HUMAN,
        payload={"decision": "Do not test deprecated API."},
    )
    resolved = compute_assessment_coverage(eng)
    assert not any(
        item["id"] == str(message.id) for item in resolved["unresolved_evidence_questions"]
    )


def test_discovered_rest_surface_requires_api_specialist_coverage(lead, metis_repos):
    from apps.targets.models import Endpoint
    from tests.observation_helpers import create_observation_event

    eng = _active_engagement(lead, slug="surface-coverage")
    recon_task, web_task = _complete_recon(eng)
    create_observation_event(
        engagement=eng,
        observation={
            "summary": "API surfaces linked from home page",
            "url": "http://192.0.2.10:3000/",
            "status_code": 200,
            "surface": {
                "links": ["http://192.0.2.10:3000/rest/user/login"],
                "js_routes": ["/api/Items"],
            },
        },
        summary="API surfaces linked from home page",
        task=recon_task,
    )
    observed = autonomy.process_observation_events(engagement=eng)
    api_task = Task.objects.get(
        engagement=eng,
        assigned_agent="api-testing-agent",
        metadata__source="autonomous_recon_observation",
    )
    api_endpoints = [
        endpoint
        for endpoint in Endpoint.objects.filter(engagement=eng)
        if endpoint.metadata.get("endpoint_class") == "api"
    ]
    assert {endpoint.path for endpoint in api_endpoints} == {
        "/rest/user/login",
        "/api/Items",
    }
    assert set(api_task.metadata["endpoint_ids"]) == {
        str(endpoint.id) for endpoint in api_endpoints
    }
    assert any(
        task.id == api_task.id for task in Task.objects.filter(engagement=eng)
    )
    web_task.refresh_from_db()
    assert web_task.status == Task.Status.COMPLETED

    snapshot = compute_assessment_coverage(eng)
    assert snapshot["completion"]["can_complete"] is False
    assert snapshot["categories"]["api"]["status"] == "IN_PROGRESS"
    api_rows = [
        row
        for row in snapshot["endpoints"]["items"]
        if row["endpoint_class"] == "api"
    ]
    assert {row["url"] for row in api_rows} == {
        "http://192.0.2.10:3000/rest/user/login",
        "http://192.0.2.10:3000/api/Items",
    }
    assert all(row["status"] == "IN_PROGRESS" for row in api_rows)
    assert any(
        item["kind"] == "ENDPOINT_UNCOVERED"
        for item in snapshot["completion"]["blocking_items"]
    )
    assert any(
        item["kind"] == "CATEGORY_INCOMPLETE" and item["id"] == "api"
        for item in snapshot["completion"]["blocking_items"]
    )

    # Completing the API specialist branch clears the endpoint/category blockers.
    api_task.status = Task.Status.COMPLETED
    api_task.save(update_fields=["status", "updated_at"])
    sync_recon_coverage(engagement=eng)
    ready = compute_assessment_coverage(eng)
    assert ready["completion"]["can_complete"] is True, ready["completion"]["blocking_reasons"]
    assert ready["categories"]["api"]["status"] == "COMPLETED"
    assert observed["follow_up_task_ids"]
