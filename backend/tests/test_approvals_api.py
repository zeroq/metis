from datetime import timedelta

import pytest
from apps.agents.models import AgentMessage, AgentRun
from apps.approvals import services
from apps.approvals.models import ApprovalDecision, ApprovalRequest
from apps.engagements.models import Engagement, EngagementAuditEvent, EngagementMembership
from apps.events.models import Event
from apps.executions.models import ToolInvocation
from apps.tasks.models import Task
from django.contrib.auth import get_user_model
from django.utils import timezone
from rest_framework.exceptions import ValidationError
from rest_framework.test import APIClient
from runtime.tools.exceptions import ToolPolicyViolation
from runtime.tools.executor import ToolExecutor, ToolInvocationRequest
from runtime.tools.sandbox import SandboxResult
from tests.test_tool_executor import FakeCatalog, StubSandbox, cli_tool, loaded, make_engagement

User = get_user_model()
pytestmark = pytest.mark.django_db


@pytest.fixture
def people():
    return {
        "lead": User.objects.create_user(username="lead", password="pw"),
        "operator": User.objects.create_user(username="operator", password="pw"),
        "reviewer": User.objects.create_user(username="reviewer", password="pw"),
        "outsider": User.objects.create_user(username="outsider", password="pw"),
    }


@pytest.fixture
def engagement(people):
    eng = Engagement.objects.create(
        slug="approval-eng",
        name="Approval Engagement",
        status=Engagement.Status.ACTIVE,
        created_by=people["lead"],
    )
    EngagementMembership.objects.create(
        engagement=eng, user=people["operator"], role="OPERATOR"
    )
    EngagementMembership.objects.create(
        engagement=eng, user=people["reviewer"], role="REVIEWER"
    )
    return eng


def _waiting_work(engagement):
    task = Task.objects.create(
        engagement=engagement,
        title="Run intrusive probe",
        status=Task.Status.RUNNING,
        claimed_by="worker-1",
    )
    run = AgentRun.objects.create(
        engagement=engagement,
        task=task,
        agent_id="web-agent",
        status=AgentRun.Status.RUNNING,
        started_at=timezone.now(),
    )
    return task, run


def _payload(task, run, **overrides):
    data = {
        "action_type": "TOOL_EXECUTION",
        "tool_id": "httpx",
        "tool_version": "1.0.0",
        "targets": ["https://inscope.example.local"],
        "args": ["-u", "https://inscope.example.local"],
        "rationale": "Probe the authorized target for exposed paths.",
        "expected_impact": "Read-only HTTP requests to the in-scope host.",
        "task_id": str(task.id),
        "agent_run_id": str(run.id),
    }
    data.update(overrides)
    return data


def test_approval_request_waiting_and_decision_resume_workflow(people, engagement):
    task, run = _waiting_work(engagement)
    client = APIClient()
    client.force_authenticate(user=people["operator"])
    created = client.post(
        "/api/engagements/approval-eng/approvals/",
        _payload(task, run),
        format="json",
    )
    assert created.status_code == 201, created.data
    approval_id = created.data["id"]
    assert created.data["status"] == "PENDING"
    assert created.data["requested_by"] == "operator"
    assert created.data["task_id"] == str(task.id)
    assert created.data["agent_run_id"] == str(run.id)
    assert len(created.data["action_fingerprint"]) == 64

    task.refresh_from_db()
    run.refresh_from_db()
    assert task.status == Task.Status.WAITING_FOR_APPROVAL
    assert run.status == AgentRun.Status.WAITING_FOR_APPROVAL
    assert AgentMessage.objects.filter(
        engagement=engagement,
        message_type=AgentMessage.MessageType.APPROVAL_REQUEST,
        task=task,
        agent_run=run,
    ).exists()
    assert EngagementAuditEvent.objects.filter(
        engagement=engagement,
        action=EngagementAuditEvent.Action.APPROVAL_REQUESTED,
        target_id=approval_id,
    ).exists()
    assert Event.objects.filter(
        engagement=engagement,
        event_type="approval.requested",
        task_id=task.id,
        agent_run_id=run.id,
    ).exists()

    # Operators and reviewers cannot decide; outsiders cannot even see it.
    for name in ("operator", "reviewer"):
        client.force_authenticate(user=people[name])
        denied = client.post(
            f"/api/engagements/approval-eng/approvals/{approval_id}/decide/",
            {"decision": "APPROVED", "rationale": "Self-approval attempt."},
            format="json",
        )
        assert denied.status_code == 403
    client.force_authenticate(user=people["outsider"])
    assert (
        client.get(
            f"/api/engagements/approval-eng/approvals/{approval_id}/"
        ).status_code
        == 404
    )

    client.force_authenticate(user=people["lead"])
    approved = client.post(
        f"/api/engagements/approval-eng/approvals/{approval_id}/decide/",
        {
            "decision": "APPROVED",
            "rationale": "Authorized for this exact target and command.",
            "constraints": {"max_requests": 100},
        },
        format="json",
    )
    assert approved.status_code == 200, approved.data
    assert approved.data["status"] == "APPROVED"
    assert approved.data["decision"]["decision"] == "APPROVED"
    assert approved.data["decision"]["actor"] == "lead"
    assert approved.data["decision"]["constraints"] == {"max_requests": 100}
    task.refresh_from_db()
    run.refresh_from_db()
    assert task.status == Task.Status.RUNNING
    assert run.status == AgentRun.Status.RUNNING
    assert AgentMessage.objects.filter(
        engagement=engagement,
        message_type=AgentMessage.MessageType.APPROVAL_RESULT,
        task=task,
        agent_run=run,
    ).exists()
    assert Event.objects.filter(
        engagement=engagement, event_type="approval.decided", task_id=task.id
    ).exists()
    assert EngagementAuditEvent.objects.filter(
        engagement=engagement,
        action=EngagementAuditEvent.Action.APPROVAL_DECIDED,
        target_id=approval_id,
    ).exists()

    # A decided approval cannot be decided twice.
    again = client.post(
        f"/api/engagements/approval-eng/approvals/{approval_id}/decide/",
        {"decision": "DENIED"},
        format="json",
    )
    assert again.status_code == 400
    assert ApprovalDecision.objects.filter(approval_request_id=approval_id).count() == 1


def test_approval_denial_cancels_waiting_task_and_run(people, engagement):
    task, run = _waiting_work(engagement)
    client = APIClient()
    client.force_authenticate(user=people["operator"])
    approval = client.post(
        "/api/engagements/approval-eng/approvals/",
        _payload(task, run),
        format="json",
    ).data
    client.force_authenticate(user=people["lead"])
    denied = client.post(
        f"/api/engagements/approval-eng/approvals/{approval['id']}/decide/",
        {"decision": "DENIED", "rationale": "Too intrusive for this window."},
        format="json",
    )
    assert denied.status_code == 200, denied.data
    assert denied.data["status"] == "DENIED"
    task.refresh_from_db()
    run.refresh_from_db()
    assert task.status == Task.Status.CANCELLED
    assert task.claimed_by == ""
    assert run.status == AgentRun.Status.CANCELLED
    assert run.finished_at is not None


def test_approval_create_validation_cross_engagement_and_permissions(people, engagement):
    task, run = _waiting_work(engagement)
    other = Engagement.objects.create(
        slug="other-approval-eng", name="Other", created_by=people["lead"]
    )
    other_task = Task.objects.create(engagement=other, title="Other task")
    client = APIClient()
    client.force_authenticate(user=people["operator"])
    for overrides in (
        {"rationale": "   "},
        {"tool_id": ""},
        {"task_id": str(other_task.id)},
        {"targets": "not-a-list"},
    ):
        response = client.post(
            "/api/engagements/approval-eng/approvals/",
            _payload(task, run, **overrides),
            format="json",
        )
        assert response.status_code == 400, overrides
    client.force_authenticate(user=people["reviewer"])
    assert (
        client.post(
            "/api/engagements/approval-eng/approvals/",
            _payload(task, run),
            format="json",
        ).status_code
        == 403
    )
    client.force_authenticate(user=people["outsider"])
    assert (
        client.post(
            "/api/engagements/approval-eng/approvals/",
            _payload(task, run),
            format="json",
        ).status_code
        == 404
    )
    client.force_authenticate(user=people["lead"])
    assert (
        client.post(
            "/api/engagements/approval-eng/approvals/",
            _payload(task, run, rationale="Approved by lead."),
            format="json",
        ).status_code
        == 201
    )


def test_approval_expiry_fails_waiting_task_and_run(people, engagement):
    task, run = _waiting_work(engagement)
    pending = services.create_approval_request(
        engagement=engagement,
        actor=people["operator"],
        data=_payload(task, run),
        task=task,
        agent_run=run,
    )
    assert task.status == Task.Status.WAITING_FOR_APPROVAL
    expired_ids = services.expire_stale_approvals(
        now=pending.expires_at + timedelta(seconds=1)
    )
    assert expired_ids == [str(pending.id)]
    pending.refresh_from_db()
    task.refresh_from_db()
    run.refresh_from_db()
    assert pending.status == ApprovalRequest.Status.EXPIRED
    assert task.status == Task.Status.FAILED
    assert run.status == AgentRun.Status.FAILED
    assert run.error_message == "Approval request expired."
    assert EngagementAuditEvent.objects.filter(
        engagement=engagement,
        action=EngagementAuditEvent.Action.APPROVAL_EXPIRED,
        target_id=str(pending.id),
    ).exists()
    assert Event.objects.filter(
        engagement=engagement, event_type="approval.expired", task_id=task.id
    ).exists()


def test_executor_accepts_only_matching_action_bound_approval(people, db):
    engagement = make_engagement(["fake-approved"])
    engagement.created_by = people["lead"]
    engagement.save(update_fields=["created_by"])
    operator = people["operator"]
    # Give the operator membership so they can request, while lead approves.
    EngagementMembership.objects.create(
        engagement=engagement, user=operator, role="OPERATOR"
    )
    catalog = FakeCatalog(
        loaded("fake-approved", cli_tool("fake-approved", requires_approval=True))
    )
    sandbox = StubSandbox(SandboxResult(0, b"ok", b"", False))
    executor = ToolExecutor(engagement, catalog=catalog, audit=True)
    executor.local_sandbox = sandbox
    request = ToolInvocationRequest(
        tool_id="fake-approved",
        targets=["inscope.example.local"],
        args=[],
    )
    action = services.canonical_tool_action(
        tool_id=request.tool_id,
        targets=request.targets,
        args=request.args,
    )

    pending = services.create_approval_request(
        engagement=engagement,
        actor=operator,
        data={
            "tool_id": "fake-approved",
            "targets": request.targets,
            "args": [],
            "rationale": "Run approved probe.",
        },
    )
    # Pending approval does not authorize.
    with pytest.raises(ToolPolicyViolation, match="not APPROVED"):
        executor.execute(
            ToolInvocationRequest(
                tool_id="fake-approved",
                targets=["inscope.example.local"],
                approval_request_id=str(pending.id),
            )
        )

    services.decide_approval_request(
        approval_request=pending,
        actor=people["lead"],
        decision="APPROVED",
        rationale="Approved exact action.",
    )
    # Matching approved action executes and is linked to the approval.
    result = executor.execute(
        ToolInvocationRequest(
            tool_id="fake-approved",
            targets=["inscope.example.local"],
            approval_request_id=str(pending.id),
        )
    )
    assert result.exit_code == 0
    invocation = ToolInvocation.objects.get(id=result.invocation_id)
    assert invocation.approval_request_id == pending.id
    assert invocation.approved is True
    assert sandbox.specs
    assert len(sandbox.specs) == 1

    # Different target or args cannot reuse the approved token.
    for changed in (
        ToolInvocationRequest(
            tool_id="fake-approved",
            targets=["other.example.local"],
            approval_request_id=str(pending.id),
        ),
        ToolInvocationRequest(
            tool_id="fake-approved",
            targets=["inscope.example.local"],
            args=["--different"],
            approval_request_id=str(pending.id),
        ),
    ):
        with pytest.raises(ToolPolicyViolation):
            executor.execute(changed)

    # Expired approval is rejected even if previously approved.
    ApprovalRequest.objects.filter(pk=pending.pk).update(
        expires_at=timezone.now() - timedelta(seconds=1)
    )
    with pytest.raises(ToolPolicyViolation, match="expired"):
        executor.execute(
            ToolInvocationRequest(
                tool_id="fake-approved",
                targets=["inscope.example.local"],
                approval_request_id=str(pending.id),
            )
        )
    assert services.action_fingerprint(action) == pending.action_fingerprint


def test_approval_cancel_and_mismatched_expiry_guard(people, engagement):
    task, run = _waiting_work(engagement)
    pending = services.create_approval_request(
        engagement=engagement,
        actor=people["operator"],
        data=_payload(task, run),
        task=task,
        agent_run=run,
    )
    client = APIClient()
    client.force_authenticate(user=people["lead"])
    cancelled = client.post(
        f"/api/engagements/approval-eng/approvals/{pending.id}/cancel/",
        format="json",
    )
    assert cancelled.status_code == 200, cancelled.data
    assert cancelled.data["status"] == "CANCELLED"
    with pytest.raises(ValidationError):
        services.decide_approval_request(
            approval_request=pending,
            actor=people["lead"],
            decision="APPROVED",
        )
