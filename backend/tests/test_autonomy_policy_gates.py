from datetime import timedelta

import pytest
from apps.agents import autonomy
from apps.agents.models import AgentRun, OrchestrationDecision
from apps.approvals import services as approval_services
from apps.approvals.models import ApprovalRequest
from apps.engagements.models import (
    Engagement,
    EngagementAuditEvent,
    EngagementMembership,
    ScopeRule,
)
from apps.events.models import Event
from apps.findings import services as finding_services
from apps.findings.models import Finding
from apps.targets.models import Endpoint, Target
from apps.tasks.models import Task
from django.contrib.auth import get_user_model
from django.utils import timezone
from rest_framework.exceptions import ValidationError
from rest_framework.test import APIClient

User = get_user_model()
pytestmark = pytest.mark.django_db


@pytest.fixture
def people():
    return {"lead": User.objects.create_user(username="lead", password="pw")}


def _engagement(people, slug="gate-eng", **kwargs):
    return Engagement.objects.create(
        slug=slug,
        name="Gate Engagement",
        status=Engagement.Status.ACTIVE,
        allowed_tools=["httpx"],
        created_by=people["lead"],
        **kwargs,
    )


def _observation_event(engagement, *, url, task=None, summary="Observation"):
    return Event.objects.create(
        engagement=engagement,
        event_type="observation.created",
        task_id=task.id if task else None,
        payload={
            "kind": "observation",
            "summary": summary,
            "agent_id": "recon-agent",
            "task_id": str(task.id) if task else None,
            "evidence_refs": ["eng/recon-output.bin"],
            "observation": {
                "summary": summary,
                "url": url,
                "status_code": 200,
            },
        },
    )


def test_default_autonomy_policy_proceeds_recon_discovery_validation_without_gates(
    people,
):
    engagement = _engagement(people)
    assert engagement.autonomy_policy["mode"] == "AUTONOMOUS"
    assert engagement.autonomy_policy["require_scope_expansion_approval"] is True
    assert engagement.autonomy_policy["require_report_release_approval"] is False
    ScopeRule.objects.create(
        engagement=engagement,
        rule_type=ScopeRule.RuleType.ALLOW,
        target_kind=ScopeRule.TargetKind.URL_PREFIX,
        pattern="http://inscope.example.local",
        added_by=people["lead"],
    )
    # Human activation/approved scope is the kickoff boundary.
    assert autonomy.kickoff_engagement(engagement=engagement, actor=people["lead"])
    recon_task = Task.objects.get(
        engagement=engagement, assigned_agent="recon-agent"
    )

    _observation_event(
        engagement,
        url="http://inscope.example.local/login",
        task=recon_task,
        summary="Login endpoint found",
    )
    observations = autonomy.process_observation_events(engagement=engagement)
    assert observations["processed"] == 1
    assert observations["rejected"] == []
    endpoint = Endpoint.objects.get(engagement=engagement)
    follow_up = Task.objects.get(
        engagement=engagement,
        assigned_agent="web-testing-agent",
        id__in=observations["follow_up_task_ids"],
    )
    assert follow_up.status == Task.Status.QUEUED

    # Discovery produces a candidate finding; the default policy routes it to
    # independent validation without human intervention.
    finding = finding_services.create_finding(
        engagement=engagement,
        actor=None,
        system_actor=True,
        data={
            "title": "SQL injection in login",
            "description": "Candidate discovered during web testing.",
            "severity": Finding.Severity.HIGH,
            "confidence": Finding.Confidence.MEDIUM,
            "target": endpoint.target,
            "endpoint": endpoint,
            "reported_by_name": "web-testing-agent",
        },
    )
    processed = autonomy.process_finding_events(engagement=engagement)
    assert processed["task_ids"]
    validation_task = Task.objects.get(
        engagement=engagement, id__in=processed["task_ids"]
    )
    assert validation_task.assigned_agent == "validation-agent"
    assert finding.id in Task.objects.get(pk=validation_task.pk).metadata.values() or str(
        finding.id
    ) in str(validation_task.metadata)
    assert not ApprovalRequest.objects.filter(engagement=engagement).exists()
    assert not OrchestrationDecision.objects.filter(
        engagement=engagement,
        action=OrchestrationDecision.Action.APPROVAL_GATE_ENQUEUED,
    ).exists()


def test_scope_expansion_gate_pauses_only_branch_and_resumes_after_approval(
    people, metis_repos
):
    lead = people["lead"]
    engagement = _engagement(people, slug="scope-gate-eng")
    ScopeRule.objects.create(
        engagement=engagement,
        rule_type=ScopeRule.RuleType.ALLOW,
        target_kind=ScopeRule.TargetKind.URL_PREFIX,
        pattern="http://inscope.example.local",
        added_by=lead,
    )
    source_task = Task.objects.create(
        engagement=engagement,
        title="Recon in-scope host",
        status=Task.Status.COMPLETED,
        assigned_agent="recon-agent",
    )
    unrelated = Task.objects.create(
        engagement=engagement, title="Unrelated queued work"
    )
    _observation_event(
        engagement,
        url="http://outside.example.local:8080/login",
        task=source_task,
        summary="Hostname resolved to another service",
    )

    result = autonomy.process_observation_events(engagement=engagement)
    assert result["processed"] == 1
    assert result["rejected"]
    approval = ApprovalRequest.objects.get(engagement=engagement)
    assert approval.status == ApprovalRequest.Status.PENDING
    assert approval.action_type == ApprovalRequest.ActionType.SCOPE_CHANGE
    assert approval.action["scope_change"]["pattern"] == (
        "http://outside.example.local:8080"
    )
    assert approval.task_id == source_task.id
    assert approval.expires_at > timezone.now()
    assert not Target.objects.filter(identifier="outside.example.local").exists()
    assert not Task.objects.filter(
        engagement=engagement, assigned_agent="web-testing-agent"
    ).exists()
    unrelated.refresh_from_db()
    assert unrelated.status == Task.Status.QUEUED
    assert OrchestrationDecision.objects.filter(
        engagement=engagement,
        action=OrchestrationDecision.Action.APPROVAL_GATE_ENQUEUED,
        details__approval_id=str(approval.id),
    ).exists()
    assert Event.objects.filter(
        engagement=engagement,
        event_type="approval.requested",
        agent_run_id=None,
        payload__action_type="SCOPE_CHANGE",
    ).exists()

    # Replaying/reprocessing does not duplicate the action-bound gate.
    autonomy.process_observation_events(engagement=engagement)
    assert ApprovalRequest.objects.filter(engagement=engagement).count() == 1

    approval_services.decide_approval_request(
        approval_request=approval,
        actor=lead,
        decision="APPROVED",
        rationale="Authorized this host and port for the approved engagement.",
        constraints={"max_paths": 20},
    )
    approval.refresh_from_db()
    assert approval.status == ApprovalRequest.Status.APPROVED
    assert approval.constraints == {"max_paths": 20}
    rule = ScopeRule.objects.get(
        engagement=engagement,
        rule_type=ScopeRule.RuleType.ALLOW,
        target_kind=ScopeRule.TargetKind.URL_PREFIX,
        pattern="http://outside.example.local:8080",
    )
    assert rule.added_by_id == lead.id
    target = Target.objects.get(
        engagement=engagement, identifier="outside.example.local"
    )
    assert Endpoint.objects.filter(engagement=engagement, target=target).exists()
    follow_up = Task.objects.get(
        engagement=engagement, assigned_agent="web-testing-agent"
    )
    assert follow_up.metadata["target_id"] == str(target.id)
    assert OrchestrationDecision.objects.filter(
        engagement=engagement,
        action=OrchestrationDecision.Action.APPROVAL_GATE_RESOLVED,
        details__approval_id=str(approval.id),
    ).exists()
    assert Event.objects.filter(
        engagement=engagement, event_type="approval.gate_resolved"
    ).exists()
    assert Event.objects.filter(
        engagement=engagement, event_type="approval.decided", payload__action_type="SCOPE_CHANGE"
    ).exists()
    assert EngagementAuditEvent.objects.filter(
        engagement=engagement,
        action=EngagementAuditEvent.Action.APPROVAL_DECIDED,
        target_id=str(approval.id),
    ).exists()
    unrelated.refresh_from_db()
    assert unrelated.status == Task.Status.QUEUED


def test_scope_gate_denial_and_expiry_never_expand_scope(people, metis_repos):
    lead = people["lead"]
    engagement = _engagement(people, slug="scope-deny-eng")
    ScopeRule.objects.create(
        engagement=engagement,
        rule_type=ScopeRule.RuleType.ALLOW,
        target_kind=ScopeRule.TargetKind.URL_PREFIX,
        pattern="http://inscope.example.local",
        added_by=lead,
    )
    _observation_event(
        engagement, url="http://denied.example.local/", summary="Denied host"
    )
    autonomy.process_observation_events(engagement=engagement)
    denied = ApprovalRequest.objects.get(engagement=engagement)
    approval_services.decide_approval_request(
        approval_request=denied,
        actor=lead,
        decision="DENIED",
        rationale="Out of authorized assessment boundary.",
    )
    denied.refresh_from_db()
    assert denied.status == ApprovalRequest.Status.DENIED
    assert not ScopeRule.objects.filter(
        engagement=engagement, pattern__contains="denied.example.local"
    ).exists()
    assert not Target.objects.filter(
        engagement=engagement, identifier="denied.example.local"
    ).exists()
    assert Event.objects.filter(
        engagement=engagement,
        event_type="approval.decided",
        payload__approval_id=str(denied.id),
        payload__decision="DENIED",
    ).exists()

    _observation_event(
        engagement, url="http://expired.example.local/", summary="Expired host"
    )
    autonomy.process_observation_events(engagement=engagement)
    pending = ApprovalRequest.objects.get(
        engagement=engagement, status=ApprovalRequest.Status.PENDING
    )
    expired = approval_services.expire_stale_approvals(
        now=pending.expires_at + timedelta(seconds=1)
    )
    assert expired == [str(pending.id)]
    pending.refresh_from_db()
    assert pending.status == ApprovalRequest.Status.EXPIRED
    assert not ScopeRule.objects.filter(
        engagement=engagement, pattern__contains="expired.example.local"
    ).exists()
    assert not Target.objects.filter(
        engagement=engagement, identifier="expired.example.local"
    ).exists()
    assert EngagementAuditEvent.objects.filter(
        engagement=engagement,
        action=EngagementAuditEvent.Action.APPROVAL_EXPIRED,
        target_id=str(pending.id),
    ).exists()
    assert Event.objects.filter(
        engagement=engagement,
        event_type="approval.expired",
        payload__approval_id=str(pending.id),
    ).exists()


def test_report_release_gate_blocks_export_until_approved(
    people, metis_repos
):
    lead = people["lead"]
    engagement = _engagement(
        people,
        slug="report-gate-eng",
        autonomy_policy={
            **Engagement._meta.get_field("autonomy_policy").default(),
            "require_report_release_approval": True,
        },
    )
    client = APIClient()
    client.force_authenticate(user=lead)
    created = client.post(
        "/api/engagements/report-gate-eng/reports/",
        {"template": "TECHNICAL", "title": "Gated Report"},
        format="json",
    )
    assert created.status_code == 201, created.data
    report_id = created.data["id"]
    report_base = f"/api/engagements/report-gate-eng/reports/{report_id}"
    export_url = f"{report_base}/export/"
    # Export cannot bypass the review/release lifecycle.
    assert client.get(export_url).status_code == 409
    assert client.post(f"{report_base}/submit-review/", {}, format="json").status_code == 200
    assert (
        client.post(
            f"{report_base}/review/",
            {"decision": "APPROVE", "rationale": "Report checked."},
            format="json",
        ).status_code
        == 200
    )
    blocked = client.post(f"{report_base}/release/", {}, format="json")
    assert blocked.status_code == 409, blocked.content
    data = blocked.json()
    assert data["action_type"] == "REPORT_RELEASE"
    approval = ApprovalRequest.objects.get(pk=data["approval_id"])
    assert approval.status == ApprovalRequest.Status.PENDING
    assert approval.action["report_id"] == report_id
    # Repeated release retries reuse the pending action-bound gate.
    again = client.post(f"{report_base}/release/", {}, format="json")
    assert again.status_code == 409
    assert again.json()["approval_id"] == str(approval.id)
    assert ApprovalRequest.objects.filter(
        engagement=engagement,
        action_type=ApprovalRequest.ActionType.REPORT_RELEASE,
    ).count() == 1

    approval_services.decide_approval_request(
        approval_request=approval,
        actor=lead,
        decision="APPROVED",
        rationale="Report checked and approved for release.",
    )
    released = client.post(f"{report_base}/release/", {}, format="json")
    assert released.status_code == 200, released.data
    assert released.data["status"] == "RELEASED"
    exported = client.get(export_url)
    assert exported.status_code == 200
    assert exported["Content-Type"].startswith("text/markdown")
    assert "Gated Report" in exported.content.decode("utf-8")
    # Report release must not enqueue orchestration work. Approval messages are
    # now durably routed (#30), so only MESSAGE_ROUTED decisions are allowed.
    assert not OrchestrationDecision.objects.filter(engagement=engagement).exclude(
        action=OrchestrationDecision.Action.MESSAGE_ROUTED
    ).exists()


def test_human_attention_request_for_agent_questions_has_timeout(
    people, metis_repos
):
    engagement = _engagement(people, slug="attention-eng")
    task = Task.objects.create(
        engagement=engagement,
        title="Blocked task",
        status=Task.Status.COMPLETED,
        assigned_agent="web-testing-agent",
    )
    run = AgentRun.objects.create(
        engagement=engagement,
        task=task,
        agent_id="web-testing-agent",
        status=AgentRun.Status.COMPLETED,
        finished_at=timezone.now(),
        output={
            "structured_output": {
                "summary": "Need credential scope decision.",
                "questions": [
                    {"question": "Should the test account be locked?"}
                ],
            }
        },
    )
    result = autonomy.process_attention_requests(engagement=engagement)
    assert result["created"] == 1
    approval = ApprovalRequest.objects.get(
        engagement=engagement,
        action_type=ApprovalRequest.ActionType.HUMAN_ATTENTION,
    )
    assert approval.agent_run_id == run.id
    assert approval.status == ApprovalRequest.Status.PENDING
    assert approval.action["reason"]
    assert approval.expires_at > timezone.now()
    # Processing again does not spawn duplicate attention requests.
    assert autonomy.process_attention_requests(engagement=engagement)["created"] == 0
    expired = approval_services.expire_stale_approvals(
        now=approval.expires_at + timedelta(seconds=1)
    )
    assert expired == [str(approval.id)]
    approval.refresh_from_db()
    assert approval.status == ApprovalRequest.Status.EXPIRED


def test_approval_api_exposes_pending_gate_reason_and_filters_by_action_type(
    people, metis_repos
):
    lead = people["lead"]
    engagement = _engagement(people, slug="gate-api-eng")
    ScopeRule.objects.create(
        engagement=engagement,
        rule_type=ScopeRule.RuleType.ALLOW,
        target_kind=ScopeRule.TargetKind.URL_PREFIX,
        pattern="http://inscope.example.local",
        added_by=lead,
    )
    _observation_event(
        engagement, url="http://api-gated.example.local/login", summary="New host"
    )
    autonomy.process_observation_events(engagement=engagement)
    approval = ApprovalRequest.objects.get(engagement=engagement)
    client = APIClient()
    client.force_authenticate(user=lead)
    response = client.get(
        "/api/engagements/gate-api-eng/approvals/",
        {"status": "PENDING", "action_type": "SCOPE_CHANGE"},
    )
    assert response.status_code == 200
    results = response.json()["results"]
    assert len(results) == 1
    gate = results[0]
    assert gate["id"] == str(approval.id)
    assert gate["action_type"] == "SCOPE_CHANGE"
    assert gate["status"] == "PENDING"
    assert gate["rationale"]
    assert gate["expected_impact"]
    assert gate["action"]["scope_change"]["pattern"] == (
        "http://api-gated.example.local"
    )
    assert gate["action"]["candidate"] == "http://api-gated.example.local/login"
    assert gate["expires_at"]
    # Other gate types are not mixed into the filtered pending queue.
    assert client.get(
        "/api/engagements/gate-api-eng/approvals/",
        {"action_type": "REPORT_RELEASE"},
    ).json()["results"] == []


def test_autonomy_policy_validation_rejects_unsafe_configuration(people):
    client = APIClient()
    client.force_authenticate(user=people["lead"])
    created = client.post(
        "/api/engagements/",
        {
            "slug": "bad-policy-eng",
            "name": "Bad Policy",
            "autonomy_policy": {
                "mode": "AUTONOMOUS",
                "unknown_gate": True,
            },
        },
        format="json",
    )
    assert created.status_code == 400
    created2 = client.post(
        "/api/engagements/",
        {
            "slug": "bad-policy-eng2",
            "name": "Bad Policy 2",
            "autonomy_policy": {
                "approval_required_tools": "httpx",
            },
        },
        format="json",
    )
    assert created2.status_code == 400


def test_policy_designated_tools_and_supervised_mode_require_tool_gates(
    people,
):
    from apps.engagements.autonomy import approval_required_tool

    engagement = _engagement(people, slug="tool-policy-eng")
    assert approval_required_tool(engagement, "httpx") is False
    engagement.autonomy_policy = {
        **engagement.autonomy_policy,
        "approval_required_tools": ["httpx"],
    }
    assert approval_required_tool(engagement, "httpx") is True
    assert approval_required_tool(engagement, "nmap") is False
    engagement.autonomy_policy = {
        **engagement.autonomy_policy,
        "require_intrusive_action_approval": False,
    }
    assert approval_required_tool(engagement, "httpx") is False
    engagement.autonomy_policy = {
        **engagement.autonomy_policy,
        "mode": "SUPERVISED",
    }
    assert approval_required_tool(engagement, "nmap") is True
