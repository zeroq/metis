import pytest
from apps.accounts.permissions import EngagementRole
from apps.agents.models import AgentRun
from apps.agents.services import claim_next_task
from apps.engagements.models import Engagement, EngagementAuditEvent, EngagementMembership
from apps.events.models import Event
from apps.tasks.models import Task
from django.contrib.auth import get_user_model
from django.utils import timezone
from rest_framework.test import APIClient

User = get_user_model()

pytestmark = pytest.mark.django_db


@pytest.fixture
def people():
    return {
        "lead": User.objects.create_user(username="rerun-lead", password="pw"),
        "operator": User.objects.create_user(username="rerun-operator", password="pw"),
        "reviewer": User.objects.create_user(username="rerun-reviewer", password="pw"),
        "observer": User.objects.create_user(username="rerun-observer", password="pw"),
        "outsider": User.objects.create_user(username="rerun-outsider", password="pw"),
    }


@pytest.fixture
def engagement(people):
    eng = Engagement.objects.create(
        slug="rerun-eng",
        name="Rerun Engagement",
        status=Engagement.Status.ACTIVE,
        created_by=people["lead"],
    )
    EngagementMembership.objects.create(
        engagement=eng, user=people["operator"], role=EngagementRole.OPERATOR
    )
    EngagementMembership.objects.create(
        engagement=eng, user=people["reviewer"], role=EngagementRole.REVIEWER
    )
    EngagementMembership.objects.create(
        engagement=eng, user=people["observer"], role=EngagementRole.OBSERVER
    )
    return eng


def _failed_task(engagement, *, status=Task.Status.FAILED):
    task = Task.objects.create(
        engagement=engagement,
        title="Enumerate API routes",
        status=status,
        assigned_agent="api-testing",
        attempt_count=2,
        claimed_by="worker-old",
        claimed_at=timezone.now(),
        lease_expires_at=timezone.now(),
        last_heartbeat_at=timezone.now(),
    )
    AgentRun.objects.create(
        engagement=engagement,
        task=task,
        agent_id="api-testing",
        status=AgentRun.Status.FAILED,
        attempt_number=1,
        error_message="Provider timeout.",
    )
    return task


def _client(user):
    client = APIClient()
    client.force_authenticate(user=user)
    return client


def test_failed_task_can_be_rerun_and_queued_for_new_attempt(people, engagement):
    task = _failed_task(engagement)
    client = _client(people["operator"])

    response = client.post(
        f"/api/engagements/{engagement.slug}/tasks/{task.id}/rerun/",
        {"rationale": "Retry after provider recovered."},
        format="json",
    )
    assert response.status_code == 200, response.data
    assert response.data["status"] == "QUEUED"

    task.refresh_from_db()
    assert task.status == Task.Status.QUEUED
    assert task.claimed_by == ""
    assert task.claimed_at is None
    assert task.lease_expires_at is None
    assert task.last_heartbeat_at is None
    # Attempt history is preserved so a new AgentRun gets attempt 3.
    assert task.attempt_count == 2

    audit = EngagementAuditEvent.objects.get(
        engagement=engagement,
        action=EngagementAuditEvent.Action.TASK_RETRY_SCHEDULED,
        target_id=str(task.id),
    )
    assert audit.actor == people["operator"]
    assert audit.rationale == "Retry after provider recovered."
    assert audit.details["previous_status"] == Task.Status.FAILED
    assert audit.details["next_attempt"] == 3
    assert audit.details["source"] == "operator_rerun"

    event = Event.objects.get(
        engagement=engagement, event_type="task.rerun_requested", task_id=task.id
    )
    assert event.actor == people["operator"]
    assert event.payload["previous_status"] == Task.Status.FAILED
    assert event.payload["next_attempt"] == 3

    claimed = claim_next_task(worker_id="worker-new", max_per_engagement=1)
    assert claimed is not None
    claimed_task, run = claimed
    assert claimed_task.id == task.id
    assert claimed_task.status == Task.Status.CLAIMED
    assert claimed_task.attempt_count == 3
    assert run.attempt_number == 3


def test_cancelled_and_completed_tasks_can_be_rerun(people, engagement):
    client = _client(people["lead"])
    for status in (Task.Status.CANCELLED, Task.Status.COMPLETED):
        task = Task.objects.create(
            engagement=engagement,
            title=f"Prior {status}",
            status=status,
            attempt_count=1,
        )
        response = client.post(
            f"/api/engagements/{engagement.slug}/tasks/{task.id}/rerun/",
            format="json",
        )
        assert response.status_code == 200, (status, response.data)
        task.refresh_from_db()
        assert task.status == Task.Status.QUEUED


def test_rerun_rejects_active_or_queued_tasks_and_active_runs(people, engagement):
    client = _client(people["lead"])
    for status in (
        Task.Status.QUEUED,
        Task.Status.CLAIMED,
        Task.Status.RUNNING,
        Task.Status.WAITING_FOR_INPUT,
        Task.Status.WAITING_FOR_APPROVAL,
        Task.Status.PAUSED,
    ):
        task = Task.objects.create(
            engagement=engagement,
            title=f"Active {status}",
            status=Task.Status.FAILED,
        )
        Task.objects.filter(pk=task.pk).update(status=status)
        response = client.post(
            f"/api/engagements/{engagement.slug}/tasks/{task.id}/rerun/",
            format="json",
        )
        assert response.status_code == 400, (status, response.data)
        assert "status" in response.data

    task = _failed_task(engagement)
    AgentRun.objects.create(
        engagement=engagement,
        task=task,
        agent_id="api-testing",
        status=AgentRun.Status.RUNNING,
        attempt_number=2,
    )
    response = client.post(
        f"/api/engagements/{engagement.slug}/tasks/{task.id}/rerun/",
        format="json",
    )
    assert response.status_code == 400
    assert "task" in response.data
    task.refresh_from_db()
    assert task.status == Task.Status.FAILED


def test_rerun_permissions_match_task_management(people, engagement):
    task = _failed_task(engagement)
    url = f"/api/engagements/{engagement.slug}/tasks/{task.id}/rerun/"

    for person_name, expected in (
        ("lead", 200),
        ("operator", 200),
        ("reviewer", 403),
        ("observer", 403),
        ("outsider", 404),
    ):
        # Reset to failed for each attempt so authorization is what is tested.
        task.status = Task.Status.FAILED
        task.save(update_fields=["status"])
        client = _client(people[person_name])
        response = client.post(url, {"rationale": "Permission check."}, format="json")
        assert response.status_code == expected, (person_name, response.data)

    anonymous = APIClient()
    assert anonymous.post(url, {}, format="json").status_code in (401, 403)


def test_rerun_validates_rationale(people, engagement):
    task = _failed_task(engagement)
    client = _client(people["lead"])
    response = client.post(
        f"/api/engagements/{engagement.slug}/tasks/{task.id}/rerun/",
        {"rationale": "x" * 2001},
        format="json",
    )
    assert response.status_code == 400
    assert "rationale" in response.data
    task.refresh_from_db()
    assert task.status == Task.Status.FAILED
