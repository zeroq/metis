from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from threading import Barrier

import pytest
from apps.agents import services as agent_services
from apps.agents.models import AgentMessage, AgentRun
from apps.engagements.models import Engagement, EngagementMembership
from apps.events.models import Event
from apps.tasks.models import Task
from django.contrib.auth import get_user_model
from django.db import connections
from django.utils import timezone
from rest_framework.exceptions import ValidationError
from rest_framework.test import APIClient

User = get_user_model()


@pytest.fixture
def people():
    return {
        "lead": User.objects.create_user(username="lead", password="pw"),
        "operator": User.objects.create_user(username="operator", password="pw"),
        "observer": User.objects.create_user(username="observer", password="pw"),
        "outsider": User.objects.create_user(username="outsider", password="pw"),
    }


@pytest.fixture
def engagement(people):
    eng = Engagement.objects.create(
        slug="agents-eng",
        name="Agents Engagement",
        status=Engagement.Status.ACTIVE,
        created_by=people["lead"],
    )
    EngagementMembership.objects.create(
        engagement=eng, user=people["observer"], role="OBSERVER"
    )
    return eng


def _task(engagement, *, title="Test task", **kwargs):
    return Task.objects.create(
        engagement=engagement,
        title=title,
        assigned_agent=kwargs.pop("assigned_agent", "recon-agent"),
        priority=kwargs.pop("priority", Task.Priority.MEDIUM),
        **kwargs,
    )


@pytest.mark.django_db
def test_claim_respects_dependencies_priority_and_engagement_limits(people):
    eng = Engagement.objects.create(
        slug="claim-eng", name="Claim", status="ACTIVE", created_by=people["lead"]
    )
    low = _task(eng, title="Low", priority=Task.Priority.LOW)
    blocked = _task(eng, title="Blocked", priority=Task.Priority.CRITICAL)
    blocked.depends_on.add(low)
    first = agent_services.claim_next_task(
        worker_id="worker-a", max_per_engagement=1
    )
    assert first is not None
    task, run = first
    assert task.id == low.id
    assert task.status == Task.Status.CLAIMED
    assert task.claimed_by == "worker-a"
    assert task.attempt_count == 1
    assert run.status == AgentRun.Status.CLAIMED
    assert run.attempt_number == 1
    assert run.worker_id == "worker-a"
    assert Event.objects.filter(event_type="task.claimed", task_id=task.id).exists()

    other = Engagement.objects.create(
        slug="other-eng", name="Other", status="ACTIVE", created_by=people["lead"]
    )
    other_task = _task(other, title="Other task")

    # Per-engagement limit blocks another task in the same engagement, but a
    # task in a different active engagement is still claimable.
    next_claim = agent_services.claim_next_task(
        worker_id="worker-b", max_per_engagement=1
    )
    assert next_claim is not None
    assert next_claim[0].id == other_task.id

    # Completing the dependency makes the blocked critical task eligible.
    low.status = Task.Status.COMPLETED
    low.save(update_fields=["status"])
    claimed = agent_services.claim_next_task(
        worker_id="worker-c", max_per_engagement=2
    )
    assert claimed is not None
    assert claimed[0].id == blocked.id


@pytest.mark.django_db
def test_worker_limit_and_inactive_engagements_are_not_claimed(people):
    paused = Engagement.objects.create(
        slug="paused-eng", name="Paused", status="PAUSED", created_by=people["lead"]
    )
    _task(paused, title="Paused task")
    assert agent_services.claim_next_task(worker_id="worker-a") is None

    active = Engagement.objects.create(
        slug="active-eng", name="Active", status="ACTIVE", created_by=people["lead"]
    )
    _task(active, title="One")
    _task(active, title="Two")
    claimed = agent_services.claim_next_task(
        worker_id="worker-a", max_per_engagement=5, max_for_worker=1
    )
    assert claimed is not None
    assert (
        agent_services.claim_next_task(
            worker_id="worker-a", max_per_engagement=5, max_for_worker=1
        )
        is None
    )


@pytest.mark.django_db
def test_retry_budget_timeout_and_cancellation(people, engagement):
    task = _task(engagement, title="Retry me", max_retries=1)
    claimed = agent_services.claim_next_task(worker_id="worker-a")
    assert claimed is not None
    task, run = claimed
    agent_services.mark_run_running(
        run=run, metadata={"provider": "fake", "model": "fake-1", "agent_version": "1.0.0"}
    )

    agent_services.fail_run(run_id=run.id, error_message="provider timeout")
    task.refresh_from_db()
    run.refresh_from_db()
    assert task.status == Task.Status.QUEUED
    assert task.attempt_count == 1
    assert task.claimed_by == ""
    assert run.status == AgentRun.Status.FAILED
    assert Event.objects.filter(event_type="task.retry_scheduled", task_id=task.id).exists()

    second = agent_services.claim_next_task(worker_id="worker-b")
    assert second is not None
    task, run2 = second
    assert run2.attempt_number == 2
    agent_services.mark_run_running(run=run2)
    agent_services.timeout_run(run_id=run2.id, error_message="timed out")
    task.refresh_from_db()
    run2.refresh_from_db()
    assert task.status == Task.Status.FAILED
    assert run2.status == AgentRun.Status.TIMED_OUT

    cancelled_task = _task(engagement, title="Cancel me")
    c_task, c_run = agent_services.claim_next_task(worker_id="worker-c")
    assert c_task.id == cancelled_task.id
    cancelled_task.status = Task.Status.CANCELLED
    cancelled_task.save(update_fields=["status"])
    agent_services.cancel_run(run_id=c_run.id)
    c_run.refresh_from_db()
    c_task.refresh_from_db()
    assert c_run.status == AgentRun.Status.CANCELLED
    assert c_task.status == Task.Status.CANCELLED


@pytest.mark.django_db
def test_stale_lease_recovery_requeues_or_fails(people, engagement):
    task = _task(engagement, title="Crash recovery", max_retries=0)
    claimed = agent_services.claim_next_task(worker_id="dead-worker")
    assert claimed is not None
    task, run = claimed
    expired = timezone.now() - timedelta(seconds=5)
    AgentRun.objects.filter(pk=run.id).update(lease_expires_at=expired)

    recovered = agent_services.recover_stale_runs()
    assert recovered == [str(run.id)]
    run.refresh_from_db()
    task.refresh_from_db()
    assert run.status == AgentRun.Status.INTERRUPTED
    assert task.status == Task.Status.FAILED
    assert task.attempt_count == 1
    assert Event.objects.filter(event_type="agent_run.interrupted", agent_run_id=run.id).exists()


@pytest.mark.django_db
def test_renew_leases_extends_active_runs(people, engagement):
    _task(engagement, title="Long run")
    task_obj, run = agent_services.claim_next_task(worker_id="worker-a")
    agent_services.mark_run_running(run=run)
    renewed = agent_services.renew_leases(
        worker_id="worker-a", run_ids=[run.id], lease_seconds=120
    )
    assert renewed == 1
    task_obj.refresh_from_db()
    run.refresh_from_db()
    assert run.lease_expires_at > timezone.now() + timedelta(seconds=60)
    assert task_obj.last_heartbeat_at is not None


@pytest.mark.django_db(transaction=True)
def test_concurrent_claims_never_duplicate(people):
    eng = Engagement.objects.create(
        slug="race-eng", name="Race", status="ACTIVE", created_by=people["lead"]
    )
    for index in range(6):
        Task.objects.create(
            engagement=eng,
            title=f"Race {index}",
            assigned_agent="recon-agent",
        )
    barrier = Barrier(6)

    def claim(worker_id):
        try:
            barrier.wait(timeout=10)
            result = agent_services.claim_next_task(
                worker_id=worker_id, max_per_engagement=10
            )
            return result[0].id if result else None
        finally:
            connections.close_all()

    with ThreadPoolExecutor(max_workers=6) as pool:
        results = list(pool.map(claim, [f"worker-{i}" for i in range(6)]))

    claimed = [item for item in results if item is not None]
    assert len(claimed) == 6
    assert len(set(claimed)) == 6
    assert AgentRun.objects.filter(engagement=eng).count() == 6
    assert set(AgentRun.objects.filter(engagement=eng).values_list("attempt_number", flat=True)) == {1}


MESSAGE_CASES = [
    ("OBSERVATION", {"summary": "Found login page"}),
    ("QUESTION", {"question": "Is staging host authorized?"}),
    ("EVIDENCE_REQUEST", {"request": "Capture response headers"}),
    ("TASK_ASSIGNMENT", {"task_id": "t-1", "summary": "Validate finding"}),
    ("TASK_STATUS", {"task_id": "t-1", "status": "RUNNING"}),
    ("FINDING_CREATED", {"finding_id": "f-1", "summary": "Candidate issue"}),
    ("FINDING_UPDATED", {"finding_id": "f-1", "summary": "Added evidence"}),
    ("CHALLENGE", {"finding_id": "f-1", "rationale": "Needs reproduction"}),
    ("VALIDATION_RESULT", {"finding_id": "f-1", "result": "CONFIRMED"}),
    ("DECISION", {"decision": "Continue testing", "rationale": "Scope allows it"}),
    ("APPROVAL_REQUEST", {"action": "Run intrusive scan", "rationale": "High impact"}),
    ("APPROVAL_RESULT", {"approval_id": "a-1", "decision": "APPROVED"}),
]


@pytest.mark.django_db
@pytest.mark.parametrize(("message_type", "payload"), MESSAGE_CASES)
def test_all_structured_message_types_validate_and_persist(people, engagement, message_type, payload):
    message = agent_services.record_agent_message(
        engagement=engagement,
        message_type=message_type,
        payload=payload,
        sender_actor=people["operator"],
        sender_type=AgentMessage.SenderType.HUMAN,
        recipient_type=AgentMessage.RecipientType.AGENT,
        recipient="recon-agent",
    )
    assert message.message_type == message_type
    assert message.schema_version == 1
    assert message.sender_name == "operator"
    assert message.correlation_id

    event = Event.objects.get(event_type="agent.message", task_id=None)
    assert event.payload["message_id"] == str(message.id)
    assert event.payload["message_type"] == message_type
    assert event.correlation_id == message.correlation_id


@pytest.mark.django_db
def test_message_schema_validation_and_redaction(people, engagement):
    with pytest.raises(ValidationError):
        agent_services.record_agent_message(
            engagement=engagement,
            message_type="OBSERVATION",
            payload={},
        )
    with pytest.raises(ValidationError):
        agent_services.record_agent_message(
            engagement=engagement,
            message_type="OBSERVATION",
            payload={"summary": "ok"},
            schema_version=2,
        )
    with pytest.raises(ValidationError):
        agent_services.record_agent_message(
            engagement=engagement,
            message_type="NOT_A_TYPE",
            payload={"summary": "ok"},
        )

    message = agent_services.record_agent_message(
        engagement=engagement,
        message_type="OBSERVATION",
        payload={"summary": "Observed password=secret-value", "headers": {"cookie": "sid=abc"}},
    )
    assert message.payload["summary"] == "Observed password=[REDACTED]"
    assert message.payload["headers"]["cookie"] == "[REDACTED]"
    event = Event.objects.get(event_type="agent.message")
    assert "secret-value" not in str(event.payload)
    assert event.payload["payload"]["headers"]["cookie"] == "[REDACTED]"


@pytest.mark.django_db
def test_task_api_exposes_failed_agent_run_reason(people, engagement):
    failed_task = _task(engagement, title="Recon failure", max_retries=0)
    failed_task.status = Task.Status.FAILED
    failed_task.save(update_fields=["status"])
    AgentRun.objects.create(
        engagement=engagement,
        task=failed_task,
        agent_id="recon-agent",
        agent_role="recon",
        status=AgentRun.Status.FAILED,
        error_message="Provider error: recon provider authentication failed",
        finished_at=timezone.now(),
    )
    queued_task = _task(engagement, title="Queued work")

    client = APIClient()
    client.force_authenticate(user=people["lead"])
    detail = client.get(f"/api/engagements/agents-eng/tasks/{failed_task.id}/")
    assert detail.status_code == 200
    assert (
        detail.data["failure_reason"]
        == "Provider error: recon provider authentication failed"
    )
    listed = client.get("/api/engagements/agents-eng/tasks/")
    assert listed.status_code == 200
    rows = {row["id"]: row for row in listed.data["results"]}
    assert (
        rows[str(failed_task.id)]["failure_reason"]
        == "Provider error: recon provider authentication failed"
    )
    assert rows[str(queued_task.id)]["failure_reason"] is None


@pytest.mark.django_db
def test_message_api_is_engagement_scoped_and_filterable(people, engagement):
    task = _task(engagement, title="Message task")
    first = agent_services.record_agent_message(
        engagement=engagement,
        message_type="OBSERVATION",
        payload={"summary": "first"},
        task=task,
    )
    second = agent_services.record_agent_message(
        engagement=engagement,
        message_type="QUESTION",
        payload={"question": "second?"},
    )

    client = APIClient()
    client.force_authenticate(user=people["observer"])
    listed = client.get("/api/engagements/agents-eng/messages/")
    assert listed.status_code == 200
    assert [row["id"] for row in listed.data["results"]] == [str(second.id), str(first.id)]
    filtered = client.get("/api/engagements/agents-eng/messages/?message_type=QUESTION")
    assert filtered.status_code == 200
    assert filtered.data["count"] == 1
    by_task = client.get(f"/api/engagements/agents-eng/messages/?task={task.id}")
    assert by_task.status_code == 200
    assert by_task.data["count"] == 1
    detail = client.get(f"/api/engagements/agents-eng/messages/{first.id}/")
    assert detail.status_code == 200
    assert detail.data["task_id"] == str(task.id)

    client.force_authenticate(user=people["outsider"])
    assert client.get("/api/engagements/agents-eng/messages/").status_code == 404
    anonymous = APIClient()
    assert anonymous.get("/api/engagements/agents-eng/messages/").status_code in (401, 403)
