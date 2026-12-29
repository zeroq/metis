"""Per-target safety limits, blackout windows, and emergency stop/resume (#53)."""

from __future__ import annotations

import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest
from apps.agents import services as agent_services
from apps.agents.models import AgentRun
from apps.approvals import services as approval_services
from apps.approvals.models import ApprovalRequest
from apps.engagements import execution_control
from apps.engagements.models import (
    Engagement,
    EngagementAuditEvent,
    EngagementMembership,
    ScopeRule,
)
from apps.events.models import Event
from apps.evidence.storage import LocalEvidenceStorage
from apps.executions.models import ToolInvocation
from apps.gitstore.catalog import CatalogRegistry
from apps.targets.models import Target
from apps.tasks.models import Task
from django.contrib.auth import get_user_model
from django.db import connections
from django.utils import timezone
from rest_framework.test import APIClient
from runtime.providers.base import (
    CompletionResponse,
    ProviderCapabilities,
    ProviderInfo,
    ProviderRole,
    Usage,
)
from runtime.tools.exceptions import ToolPolicyViolation
from runtime.tools.executor import ToolExecutor, ToolInvocationRequest
from runtime.tools.sandbox import SandboxResult
from runtime.worker import Worker

User = get_user_model()


@pytest.fixture
def people(db):
    return {
        "lead": User.objects.create_user(username="lead", password="pw"),
        "operator": User.objects.create_user(username="operator", password="pw"),
        "reviewer": User.objects.create_user(username="reviewer", password="pw"),
        "outsider": User.objects.create_user(username="outsider", password="pw"),
    }


def _engagement(people, *, slug="safety-eng", policy=None, allowed_tools=("httpx",)):
    engagement = Engagement.objects.create(
        slug=slug,
        name="Execution Safety",
        status=Engagement.Status.ACTIVE,
        allowed_tools=list(allowed_tools),
        created_by=people["lead"],
    )
    if policy:
        engagement.execution_policy = {
            **engagement.execution_policy,
            **policy,
        }
        engagement.save(update_fields=["execution_policy"])
    ScopeRule.objects.create(
        engagement=engagement,
        rule_type=ScopeRule.RuleType.ALLOW,
        target_kind=ScopeRule.TargetKind.DOMAIN,
        pattern="inscope.example.local",
        added_by=people["lead"],
    )
    return engagement


def _add_member(engagement, user, role):
    EngagementMembership.objects.create(engagement=engagement, user=user, role=role)


class _RecordingSandbox:
    def __init__(self):
        self.specs = []

    def run(self, spec):
        self.specs.append(spec)
        return SandboxResult(
            0,
            b'{"url":"https://inscope.example.local/","status_code":200}',
            b"",
            False,
        )


class _BlockingSandbox:
    def __init__(self):
        self.specs = []
        self.started = threading.Event()
        self.release = threading.Event()

    def run(self, spec):
        self.specs.append(spec)
        self.started.set()
        self.release.wait(10)
        return SandboxResult(
            0,
            b'{"url":"https://inscope.example.local/","status_code":200}',
            b"",
            False,
        )


def _executor(engagement, sandbox, tmp_path, name="evidence"):
    executor = ToolExecutor(
        engagement,
        catalog=CatalogRegistry(),
        evidence_storage=LocalEvidenceStorage(tmp_path / name),
    )
    executor.docker_sandbox = sandbox
    return executor


class _ScriptedProvider:
    def __init__(self, handler=None):
        self.handler = handler
        self.model = "fake-model"
        self.requests = []
        self.config = SimpleNamespace(
            provider_id=ProviderRole.OPENAI_COMPATIBLE,
            default_model=self.model,
            base_url="https://example.invalid/v1",
        )

    def discover(self):
        return ProviderInfo(
            provider_id=ProviderRole.OPENAI_COMPATIBLE,
            model=self.model,
            capabilities=ProviderCapabilities(
                streaming=False,
                tool_calling=True,
                structured_output=True,
            ),
            name="Scripted",
        )

    def complete(self, request):
        self.requests.append(request)
        if self.handler is not None:
            return self.handler(request)
        return CompletionResponse(
            content='{"summary":"completed"}',
            usage=Usage(prompt_tokens=1, completion_tokens=1, total_tokens=2),
            model=self.model,
            finish_reason="stop",
        )


# ----------------------------------------------------- policy validation/API


@pytest.mark.django_db
def test_policy_accepts_safety_limits_and_rejects_invalid_blackout(
    people, metis_repos
):
    client = APIClient()
    engagement = _engagement(people)
    _add_member(engagement, people["lead"], "LEAD")
    client.force_authenticate(user=people["lead"])

    policy = {
        **engagement.execution_policy,
        "max_requests_per_second_per_target": 4,
        "max_requests_per_minute_per_target": 120,
        "min_target_interval_ms": 250,
        "max_concurrent_tool_calls_per_target": 2,
        "max_concurrent_agent_runs_per_target": 1,
        "blackout_windows": [
            {
                "start": "22:00",
                "end": "06:00",
                "timezone": "Europe/Berlin",
                "days": ["mon", "TUE"],
            }
        ],
    }
    response = client.patch(
        f"/api/engagements/{engagement.slug}/",
        {"execution_policy": policy},
        format="json",
    )
    assert response.status_code == 200, response.data
    assert response.data["execution_policy"]["blackout_windows"] == [
        {
            "start": "22:00",
            "end": "06:00",
            "timezone": "Europe/Berlin",
            "days": ["MON", "TUE"],
        }
    ]
    assert response.data["execution_policy"]["max_requests_per_second_per_target"] == 4

    for invalid in (
        {**policy, "blackout_windows": [{"start": "22:00", "end": "06:00", "timezone": "Mars/Olympus"}]},
        {**policy, "blackout_windows": [{"start": "25:00", "end": "06:00", "timezone": "UTC"}]},
        {**policy, "max_concurrent_agent_runs_per_target": -1},
        {**policy, "unknown_limit": 5},
    ):
        bad = client.patch(
            f"/api/engagements/{engagement.slug}/",
            {"execution_policy": invalid},
            format="json",
        )
        assert bad.status_code == 400

    # Stop state cannot be forged through the general engagement PATCH API.
    forged = client.patch(
        f"/api/engagements/{engagement.slug}/",
        {
            "execution_stopped_at": timezone.now().isoformat(),
            "execution_stop_reason": "forged",
        },
        format="json",
    )
    assert forged.status_code == 200
    engagement.refresh_from_db()
    assert engagement.execution_stopped_at is None
    assert engagement.execution_stop_reason == ""

    status = client.get(f"/api/engagements/{engagement.slug}/execution/")
    assert status.status_code == 200
    data = status.data
    assert data["stopped"] is False
    assert data["limits"]["max_requests_per_second_per_target"] == 4
    assert data["limits"]["max_concurrent_tool_calls_per_target"] == 2
    assert data["limits"]["max_concurrent_agent_runs_per_target"] == 1
    assert data["limits"]["blackout_windows"][0]["timezone"] == "Europe/Berlin"
    assert data["throttling"]["enabled"] is True


# ------------------------------------------------------ tool policy enforcement


@pytest.mark.django_db
def test_per_second_limit_and_active_blackout_block_before_sandbox(
    people, tmp_path
):
    engagement = _engagement(
        people,
        slug="rate-limit-eng",
        policy={"max_requests_per_second_per_target": 1},
    )
    sandbox = _RecordingSandbox()
    executor = _executor(engagement, sandbox, tmp_path)
    request = ToolInvocationRequest(
        tool_id="httpx", targets=["https://inscope.example.local/"]
    )
    assert executor.execute(request).exit_code == 0
    with pytest.raises(ToolPolicyViolation, match="Per-target rate limit exceeded"):
        executor.execute(request)
    assert len(sandbox.specs) == 1
    latest = ToolInvocation.objects.latest("started_at")
    assert latest.status == ToolInvocation.Status.BLOCKED
    assert latest.admitted_at is None

    now = datetime.now(UTC)
    blackout_engagement = _engagement(
        people,
        slug="blackout-eng",
        policy={
            "blackout_windows": [
                {
                    "start": (now - timedelta(minutes=2)).strftime("%H:%M"),
                    "end": (now + timedelta(minutes=2)).strftime("%H:%M"),
                    "timezone": "UTC",
                }
            ]
        },
    )
    blocked_sandbox = _RecordingSandbox()
    blocked_executor = _executor(
        blackout_engagement, blocked_sandbox, tmp_path, "blackout-evidence"
    )
    with pytest.raises(ToolPolicyViolation, match="active blackout window"):
        blocked_executor.execute(request)
    assert blocked_sandbox.specs == []
    blocked = ToolInvocation.objects.latest("started_at")
    assert blocked.engagement_id == blackout_engagement.id
    assert blocked.status == ToolInvocation.Status.BLOCKED


@pytest.mark.django_db(transaction=True)
def test_parallel_workers_cannot_exceed_per_target_rate_limit(people, tmp_path):
    engagement = _engagement(
        people,
        slug="parallel-rate-eng",
        policy={"max_requests_per_second_per_target": 1},
    )
    request = ToolInvocationRequest(
        tool_id="httpx", targets=["https://inscope.example.local/"]
    )
    barrier = threading.Barrier(4)
    blocked = []
    succeeded = []

    def worker(index):
        try:
            executor = _executor(
                engagement, _RecordingSandbox(), tmp_path, f"parallel-{index}"
            )
            barrier.wait(timeout=10)
            try:
                executor.execute(request)
                succeeded.append(index)
            except ToolPolicyViolation as exc:
                assert "Per-target rate limit exceeded" in str(exc)
                blocked.append(index)
        finally:
            connections.close_all()

    with ThreadPoolExecutor(max_workers=4) as pool:
        futures = [pool.submit(worker, index) for index in range(4)]
        for future in futures:
            future.result(timeout=20)

    assert len(succeeded) == 1
    assert len(blocked) == 3
    assert (
        ToolInvocation.objects.filter(
            engagement=engagement, status=ToolInvocation.Status.SUCCEEDED
        ).count()
        == 1
    )
    assert (
        ToolInvocation.objects.filter(
            engagement=engagement, status=ToolInvocation.Status.BLOCKED
        ).count()
        == 3
    )


@pytest.mark.django_db(transaction=True)
def test_per_target_tool_concurrency_under_parallel_executors(people, tmp_path):
    engagement = _engagement(
        people,
        slug="tool-concurrency-eng",
        policy={"max_concurrent_tool_calls_per_target": 1},
    )
    sandbox = _BlockingSandbox()
    request = ToolInvocationRequest(
        tool_id="httpx", targets=["https://inscope.example.local/"]
    )
    first_executor = _executor(engagement, sandbox, tmp_path, "ev1")
    second_executor = _executor(engagement, sandbox, tmp_path, "ev2")
    first_result = {}

    def run_first():
        try:
            first_result["result"] = first_executor.execute(request)
        finally:
            connections.close_all()

    with ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(run_first)
        assert sandbox.started.wait(timeout=10)
        with pytest.raises(
            ToolPolicyViolation, match="Per-target concurrency limit reached"
        ):
            second_executor.execute(request)
        sandbox.release.set()
        future.result(timeout=10)

    assert first_result["result"].exit_code == 0
    assert len(sandbox.specs) == 1
    assert (
        ToolInvocation.objects.filter(
            engagement=engagement, status=ToolInvocation.Status.BLOCKED
        ).count()
        == 1
    )


@pytest.mark.django_db
def test_per_target_agent_run_concurrency_gates_task_claims(people):
    engagement = _engagement(
        people,
        slug="agent-concurrency-eng",
        policy={"max_concurrent_agent_runs_per_target": 1},
    )
    target = Target.objects.create(
        engagement=engagement,
        kind=Target.Kind.DOMAIN,
        identifier="inscope.example.local",
    )
    first = Task.objects.create(
        engagement=engagement, title="First", assigned_agent="recon-agent"
    )
    second = Task.objects.create(
        engagement=engagement, title="Second", assigned_agent="recon-agent"
    )
    first.targets.add(target)
    second.targets.add(target)
    third = Task.objects.create(
        engagement=engagement, title="Other target", assigned_agent="recon-agent"
    )
    other_target = Target.objects.create(
        engagement=engagement,
        kind=Target.Kind.DOMAIN,
        identifier="other.example.local",
    )
    third.targets.add(other_target)

    claimed = agent_services.claim_next_task(
        worker_id="worker-a", max_per_engagement=10
    )
    assert claimed is not None
    first_task, _ = claimed
    assert first_task.id == first.id
    # Same-target task is held back while another target remains eligible.
    claimed = agent_services.claim_next_task(
        worker_id="worker-b", max_per_engagement=10
    )
    assert claimed is not None
    assert claimed[0].id == third.id
    assert (
        agent_services.claim_next_task(
            worker_id="worker-c", max_per_engagement=10
        )
        is None
    )
    first.status = Task.Status.COMPLETED
    first.save(update_fields=["status"])
    claimed = agent_services.claim_next_task(
        worker_id="worker-d", max_per_engagement=10
    )
    assert claimed is not None
    assert claimed[0].id == second.id


# -------------------------------------------------- emergency stop and resume


@pytest.mark.django_db
def test_emergency_stop_permissions_safe_resume_and_scope_preservation(
    people, metis_repos
):
    client = APIClient()
    engagement = _engagement(people, slug="stop-api-eng")
    other = _engagement(people, slug="other-eng")
    _add_member(engagement, people["operator"], "OPERATOR")
    _add_member(engagement, people["reviewer"], "REVIEWER")
    rule_count = engagement.scope_rules.count()
    policy_before = dict(engagement.execution_policy)

    active_task = Task.objects.create(
        engagement=engagement,
        title="Active work",
        status=Task.Status.CLAIMED,
        assigned_agent="recon-agent",
        attempt_count=1,
        claimed_by="worker-1",
    )
    active_run = AgentRun.objects.create(
        engagement=engagement,
        task=active_task,
        status=AgentRun.Status.RUNNING,
        attempt_number=1,
    )
    queued_task = Task.objects.create(
        engagement=engagement, title="Queued work", assigned_agent="recon-agent"
    )
    other_task = Task.objects.create(
        engagement=other, title="Other engagement", status=Task.Status.RUNNING
    )
    other_run = AgentRun.objects.create(
        engagement=other,
        task=other_task,
        status=AgentRun.Status.RUNNING,
        attempt_number=1,
    )

    client.force_authenticate(user=people["reviewer"])
    assert (
        client.post(
            f"/api/engagements/{engagement.slug}/execution/stop/",
            {"reason": "no"},
            format="json",
        ).status_code
        == 403
    )
    client.force_authenticate(user=people["outsider"])
    assert (
        client.post(
            f"/api/engagements/{engagement.slug}/execution/stop/",
            {"reason": "no"},
            format="json",
        ).status_code
        == 404
    )

    client.force_authenticate(user=people["operator"])
    response = client.post(
        f"/api/engagements/{engagement.slug}/execution/stop/",
        {"reason": "Client requested pause"},
        format="json",
    )
    assert response.status_code == 200, response.data
    assert response.data["stopped"] is True
    assert response.data["stop_reason"] == "Client requested pause"
    assert response.data["stopped_by"] == "operator"
    active_task.refresh_from_db()
    active_run.refresh_from_db()
    queued_task.refresh_from_db()
    other_task.refresh_from_db()
    other_run.refresh_from_db()
    assert active_task.status == Task.Status.PAUSED
    assert active_task.attempt_count == 1
    assert active_task.claimed_by == ""
    assert active_run.status == AgentRun.Status.INTERRUPTED
    assert "Client requested pause" in active_run.error_message
    assert queued_task.status == Task.Status.PAUSED
    # Another engagement is unaffected.
    assert other_task.status == Task.Status.RUNNING
    assert other_run.status == AgentRun.Status.RUNNING
    engagement.refresh_from_db()
    assert engagement.scope_rules.count() == rule_count
    assert engagement.execution_policy == policy_before
    assert engagement.status == Engagement.Status.ACTIVE
    assert EngagementAuditEvent.objects.filter(
        engagement=engagement,
        action=EngagementAuditEvent.Action.ENGAGEMENT_EXECUTION_STOPPED,
    ).exists()
    assert Event.objects.filter(
        engagement=engagement, event_type="engagement.execution_stopped"
    ).exists()
    assert Event.objects.filter(
        engagement=engagement, event_type="task.paused"
    ).count() == 2

    # Claims and resumable runs are blocked for the stopped engagement, while
    # the unaffected engagement still claims work.
    assert (
        agent_services.claim_next_resumable_run(worker_id="worker-x") is None
    )
    # Idempotent second stop does not create another stop audit row.
    second_stop = client.post(
        f"/api/engagements/{engagement.slug}/execution/stop/",
        {"reason": "again"},
        format="json",
    )
    assert second_stop.status_code == 200
    assert EngagementAuditEvent.objects.filter(
        engagement=engagement,
        action=EngagementAuditEvent.Action.ENGAGEMENT_EXECUTION_STOPPED,
    ).count() == 1

    # In-flight completion after stop must not overwrite paused/interrupted state.
    finished = agent_services.complete_run(run_id=active_run.id, output={"summary": "late"})
    assert finished.status == AgentRun.Status.INTERRUPTED
    active_task.refresh_from_db()
    assert active_task.status == Task.Status.PAUSED

    # Scope changes made while stopped are independent; approval gates are not
    # granted by stop/resume.
    approval = ApprovalRequest.objects.create(
        engagement=engagement,
        action_type=ApprovalRequest.ActionType.TOOL_EXECUTION,
        tool_id="httpx",
        action_fingerprint="a" * 64,
        rationale="Run intrusive probe",
        expires_at=timezone.now() + timedelta(hours=1),
        task=active_task,
        agent_run=active_run,
    )
    resumed = client.post(
        f"/api/engagements/{engagement.slug}/execution/resume/",
        {"rationale": "Client confirmed resume"},
        format="json",
    )
    assert resumed.status_code == 200, resumed.data
    assert resumed.data["stopped"] is False
    assert resumed.data["stopped_by"] is None
    active_task.refresh_from_db()
    queued_task.refresh_from_db()
    assert active_task.status == Task.Status.QUEUED
    assert queued_task.status == Task.Status.QUEUED
    approval.refresh_from_db()
    assert approval.status == ApprovalRequest.Status.PENDING

    # Second resume is idempotent (no extra requeue events/tasks).
    count_before = Event.objects.filter(
        engagement=engagement, event_type="task.requeued"
    ).count()
    again = client.post(
        f"/api/engagements/{engagement.slug}/execution/resume/",
        {"rationale": "again"},
        format="json",
    )
    assert again.status_code == 200
    assert (
        Event.objects.filter(
            engagement=engagement, event_type="task.requeued"
        ).count()
        == count_before
    )


@pytest.mark.django_db
def test_resume_does_not_bypass_approved_run_claim_or_auto_grant_gate(
    people, metis_repos
):
    engagement = _engagement(people, slug="gate-stop-eng")
    task = Task.objects.create(
        engagement=engagement,
        title="Waiting task",
        status=Task.Status.WAITING_FOR_APPROVAL,
        assigned_agent="recon-agent",
    )
    run = AgentRun.objects.create(
        engagement=engagement,
        task=task,
        status=AgentRun.Status.WAITING_FOR_APPROVAL,
        attempt_number=1,
    )
    approval = ApprovalRequest.objects.create(
        engagement=engagement,
        action_type=ApprovalRequest.ActionType.TOOL_EXECUTION,
        tool_id="httpx",
        action_fingerprint="b" * 64,
        rationale="Approve probe",
        expires_at=timezone.now() + timedelta(hours=1),
        task=task,
        agent_run=run,
    )

    execution_control.stop_engagement_execution(
        engagement=engagement, actor=people["lead"], reason="Pause all work"
    )
    task.refresh_from_db()
    run.refresh_from_db()
    assert task.status == Task.Status.PAUSED
    assert run.status == AgentRun.Status.INTERRUPTED

    approval_services.decide_approval_request(
        approval_request=approval,
        actor=people["lead"],
        decision="APPROVED",
        rationale="Approved while stopped, must not resume yet",
    )
    task.refresh_from_db()
    run.refresh_from_db()
    approval.refresh_from_db()
    assert approval.status == ApprovalRequest.Status.APPROVED
    assert task.status == Task.Status.PAUSED
    assert run.status == AgentRun.Status.INTERRUPTED

    execution_control.resume_engagement_execution(
        engagement=engagement, actor=people["lead"], rationale="Controlled resume"
    )
    task.refresh_from_db()
    run.refresh_from_db()
    approval.refresh_from_db()
    assert task.status == Task.Status.QUEUED
    assert run.status == AgentRun.Status.INTERRUPTED
    assert approval.status == ApprovalRequest.Status.APPROVED

    # A pre-approved resumable run is not claimable while execution is stopped.
    resumable_task = Task.objects.create(
        engagement=engagement,
        title="Resumable",
        status=Task.Status.RUNNING,
        assigned_agent="recon-agent",
    )
    resumable_run = AgentRun.objects.create(
        engagement=engagement,
        task=resumable_task,
        status=AgentRun.Status.RUNNING,
        attempt_number=1,
        metadata={"pending_approval": {"approval_request_id": str(approval.id)}},
    )
    resumable_approval = ApprovalRequest.objects.create(
        engagement=engagement,
        action_type=ApprovalRequest.ActionType.TOOL_EXECUTION,
        tool_id="httpx",
        action_fingerprint="c" * 64,
        rationale="Resume me",
        status=ApprovalRequest.Status.APPROVED,
        expires_at=timezone.now() + timedelta(hours=1),
        task=resumable_task,
        agent_run=resumable_run,
    )
    resumable_run.metadata = {
        "pending_approval": {"approval_request_id": str(resumable_approval.id)}
    }
    resumable_run.save(update_fields=["metadata"])
    execution_control.stop_engagement_execution(
        engagement=engagement, actor=people["lead"], reason="Stop again"
    )
    # Restore a state equivalent to approval service leaving a resumable run.
    Task.objects.filter(pk=resumable_task.pk).update(status=Task.Status.RUNNING)
    AgentRun.objects.filter(pk=resumable_run.pk).update(
        status=AgentRun.Status.RUNNING, lease_expires_at=None
    )
    resumable_run.metadata = {
        "pending_approval": {"approval_request_id": str(resumable_approval.id)}
    }
    resumable_run.save(update_fields=["metadata"])
    assert agent_services.claim_next_resumable_run(worker_id="worker-a") is None
    Engagement.objects.filter(pk=engagement.pk).update(execution_stopped_at=None)
    claimed = agent_services.claim_next_resumable_run(worker_id="worker-a")
    assert claimed is not None
    assert claimed[1].id == resumable_run.id


@pytest.mark.django_db(transaction=True)
def test_emergency_stop_interrupts_live_worker_and_resume_runs_once(
    people, settings
):
    settings.METIS_WORKER_CANCEL_POLL_INTERVAL = 0.02
    engagement = _engagement(people, slug="live-stop-eng")
    other = _engagement(people, slug="live-other-eng")
    task = Task.objects.create(
        engagement=engagement,
        title="Live run",
        assigned_agent="recon-agent",
        timeout_seconds=30,
        max_retries=2,
    )
    started = threading.Event()
    release = threading.Event()

    def handler(request):
        started.set()
        release.wait(10)
        return CompletionResponse(content='{"summary":"late"}')

    provider = _ScriptedProvider(handler=handler)
    worker = Worker(
        worker_id="stop-worker", provider_factory=lambda: provider
    )
    assert worker.run_once() >= 1
    assert started.wait(timeout=10)

    execution_control.stop_engagement_execution(
        engagement=engagement, actor=people["lead"], reason="Operator halt"
    )
    assert worker.wait_for_idle(timeout=10)
    release.set()

    task.refresh_from_db()
    run = AgentRun.objects.get(task=task, status=AgentRun.Status.INTERRUPTED)
    assert task.status == Task.Status.PAUSED
    assert "Operator halt" in run.error_message
    assert task.attempt_count == 1
    # While stopped, a tool call is rejected centrally and recorded as blocked.
    sandbox = _RecordingSandbox()
    executor = _executor(engagement, sandbox, settings.METIS_EVIDENCE_DIR)
    with pytest.raises(ToolPolicyViolation, match="execution is stopped"):
        executor.execute(
            ToolInvocationRequest(
                tool_id="httpx", targets=["https://inscope.example.local/"]
            )
        )
    assert sandbox.specs == []
    assert ToolInvocation.objects.filter(
        engagement=engagement, status=ToolInvocation.Status.BLOCKED
    ).exists()
    # Other engagement work continues to be claimable.
    Task.objects.create(
        engagement=other,
        title="Other live",
        assigned_agent="recon-agent",
        timeout_seconds=30,
    )
    other_claim = agent_services.claim_next_task(
        worker_id="other-worker", max_per_engagement=10
    )
    assert other_claim is not None
    assert other_claim[0].engagement_id == other.id

    execution_control.resume_engagement_execution(
        engagement=engagement, actor=people["lead"], rationale="Cleared"
    )
    execution_control.resume_engagement_execution(
        engagement=engagement, actor=people["lead"], rationale="Idempotent"
    )
    task.refresh_from_db()
    assert task.status == Task.Status.QUEUED
    resumed_worker = Worker(
        worker_id="resume-worker", provider_factory=lambda: _ScriptedProvider()
    )
    assert resumed_worker.run_once() == 1
    assert resumed_worker.wait_for_idle(timeout=10)
    task.refresh_from_db()
    assert task.status == Task.Status.COMPLETED
    assert AgentRun.objects.filter(task=task).count() == 2
    assert AgentRun.objects.filter(
        task=task, status=AgentRun.Status.COMPLETED
    ).count() == 1
