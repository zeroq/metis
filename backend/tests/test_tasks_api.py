import pytest
from apps.engagements.models import Engagement, EngagementAuditEvent, EngagementMembership
from apps.events.models import Event
from apps.tasks.models import Task
from django.contrib.auth import get_user_model
from rest_framework.test import APIClient

User = get_user_model()

pytestmark = pytest.mark.django_db


@pytest.fixture
def people():
    return {
        "lead": User.objects.create_user(username="lead", password="pw"),
        "operator": User.objects.create_user(username="operator", password="pw"),
        "reviewer": User.objects.create_user(username="reviewer", password="pw"),
        "observer": User.objects.create_user(username="observer", password="pw"),
        "outsider": User.objects.create_user(username="outsider", password="pw"),
        "staff": User.objects.create_user(username="staff", password="pw", is_staff=True),
    }


@pytest.fixture
def engagement(people):
    eng = Engagement.objects.create(
        slug="task-eng",
        name="Task Engagement",
        status=Engagement.Status.ACTIVE,
        created_by=people["lead"],
    )
    EngagementMembership.objects.create(engagement=eng, user=people["operator"], role="OPERATOR")
    EngagementMembership.objects.create(engagement=eng, user=people["reviewer"], role="REVIEWER")
    EngagementMembership.objects.create(engagement=eng, user=people["observer"], role="OBSERVER")
    return eng


def _create_task(client, payload=None, slug="task-eng"):
    return client.post(
        f"/api/engagements/{slug}/tasks/",
        payload or {"title": "Enumerate routes", "assigned_agent": "recon"},
        format="json",
    )


def test_create_list_retrieve_task_with_dependencies_and_events(people, engagement, metis_repos):
    client = APIClient()
    client.force_authenticate(user=people["operator"])
    created = _create_task(
        client,
        {
            "title": "Enumerate routes",
            "description": "Collect API routes.",
            "priority": "HIGH",
            "owner": "operator",
            "assigned_agent": "api-agent",
            "scope": "api.example.local",
        },
    )
    assert created.status_code == 201, created.data
    body = created.data
    assert body["status"] == "QUEUED"
    assert body["priority"] == "HIGH"
    assert body["owner"] == "operator"
    assert body["assigned_agent"] == "api-agent"
    assert body["scope"] == "api.example.local"
    assert body["created_by"] == "operator"
    assert body["depends_on"] == []
    task = Task.objects.get(id=body["id"])

    dependent = _create_task(
        client,
        {
            "title": "Test routes",
            "priority": "CRITICAL",
            "depends_on": [str(task.id)],
        },
    )
    assert dependent.status_code == 201, dependent.data
    assert dependent.data["depends_on"] == [str(task.id)]

    listed = client.get("/api/engagements/task-eng/tasks/")
    assert listed.status_code == 200
    assert listed.data["count"] == 2
    filtered = client.get("/api/engagements/task-eng/tasks/?status=QUEUED")
    assert filtered.status_code == 200
    assert filtered.data["count"] == 2
    assert client.get("/api/engagements/task-eng/tasks/?status=BOGUS").status_code == 400

    detail = client.get(f"/api/engagements/task-eng/tasks/{task.id}/")
    assert detail.status_code == 200
    assert detail.data["title"] == "Enumerate routes"

    audit = EngagementAuditEvent.objects.get(
        engagement=engagement, action=EngagementAuditEvent.Action.TASK_CREATED, target_id=str(task.id)
    )
    assert audit.actor == people["operator"]
    assert audit.details["task"]["title"] == "Enumerate routes"
    event = Event.objects.get(
        engagement=engagement, event_type="task.created", task_id=task.id
    )
    assert event.correlation_id == audit.correlation_id
    assert event.payload["task"]["title"] == "Enumerate routes"
    assert event.payload["summary"] == "Created task 'Enumerate routes'."


def test_task_input_validation_and_owned_roles(people, engagement):
    client = APIClient()
    client.force_authenticate(user=people["lead"])

    for payload in (
        {"title": "   "},
        {"title": "x", "owner": "does-not-exist"},
        {"title": "x", "priority": "NOPE"},
    ):
        response = _create_task(client, payload)
        assert response.status_code == 400, payload

    other = Engagement.objects.create(
        slug="other-eng", name="Other", created_by=people["lead"]
    )
    other_task = Task.objects.create(engagement=other, title="Other task")
    cross = _create_task(
        client, {"title": "Cross", "depends_on": [str(other_task.id)]}
    )
    assert cross.status_code == 400
    assert "depends_on" in cross.data

    task = _create_task(client).data
    self_dep = client.patch(
        f"/api/engagements/task-eng/tasks/{task['id']}/",
        {"depends_on": [task["id"]]},
        format="json",
    )
    assert self_dep.status_code == 400
    assert "depends_on" in self_dep.data


def test_task_state_machine_and_rationale_audit(people, engagement):
    client = APIClient()
    client.force_authenticate(user=people["operator"])
    task = _create_task(client).data
    url = f"/api/engagements/task-eng/tasks/{task['id']}/"

    invalid = client.patch(url, {"status": "COMPLETED"}, format="json")
    assert invalid.status_code == 400
    assert "status" in invalid.data

    for status in ("CLAIMED", "RUNNING", "WAITING_FOR_INPUT", "RUNNING"):
        response = client.patch(url, {"status": status}, format="json")
        assert response.status_code == 200, (status, response.data)
        assert response.data["status"] == status

    completed = client.patch(
        url,
        {
            "status": "COMPLETED",
            "rationale": "Verified against staging target.",
            "assigned_agent": "web-agent",
        },
        format="json",
    )
    assert completed.status_code == 200, completed.data
    assert completed.data["status"] == "COMPLETED"
    assert completed.data["assigned_agent"] == "web-agent"

    audit = EngagementAuditEvent.objects.filter(
        engagement=engagement,
        action=EngagementAuditEvent.Action.TASK_STATUS_CHANGED,
        target_id=str(task["id"]),
    ).order_by("-created_at").first()
    assert audit.rationale == "Verified against staging target."
    assert audit.details["before"]["status"] == "RUNNING"
    assert audit.details["after"]["status"] == "COMPLETED"

    event = Event.objects.filter(
        engagement=engagement,
        event_type="task.status_changed",
        task_id=task["id"],
    ).order_by("-created_at").first()
    assert event.correlation_id == audit.correlation_id
    assert event.payload["after"]["status"] == "COMPLETED"

    terminal = client.patch(url, {"status": "RUNNING"}, format="json")
    assert terminal.status_code == 400


def test_task_permissions_and_hidden_resources(people, engagement):
    client = APIClient()
    client.force_authenticate(user=people["operator"])
    task = _create_task(client).data
    url = f"/api/engagements/task-eng/tasks/{task['id']}/"

    for name in ("reviewer", "observer"):
        client.force_authenticate(user=people[name])
        assert client.get("/api/engagements/task-eng/tasks/").status_code == 200
        assert client.get(url).status_code == 200
        assert _create_task(client).status_code == 403
        assert (
            client.patch(url, {"title": f"Denied {name}"}, format="json").status_code
            == 403
        )

    client.force_authenticate(user=people["outsider"])
    assert client.get("/api/engagements/task-eng/tasks/").status_code == 404
    assert client.get(url).status_code == 404
    assert _create_task(client).status_code == 404

    client.force_authenticate(user=people["staff"])
    staff_created = _create_task(client)
    assert staff_created.status_code == 201
    assert (
        client.patch(
            url, {"title": "Staff updated"}, format="json"
        ).status_code
        == 200
    )

    anonymous = APIClient()
    assert anonymous.get("/api/engagements/task-eng/tasks/").status_code in (401, 403)


def test_task_cycle_detection(people, engagement):
    client = APIClient()
    client.force_authenticate(user=people["operator"])
    first = _create_task(client, {"title": "First"}).data
    second = _create_task(
        client, {"title": "Second", "depends_on": [first["id"]]}
    ).data

    cycle = client.patch(
        f"/api/engagements/task-eng/tasks/{first['id']}/",
        {"depends_on": [second["id"]]},
        format="json",
    )
    assert cycle.status_code == 400
    assert "depends_on" in cycle.data


def test_task_provider_and_model_selection_is_persisted_and_audited(
    people, engagement, metis_repos
):
    client = APIClient()
    client.force_authenticate(user=people["operator"])
    created = _create_task(
        client,
        {
            "title": "Probe Juice Shop",
            "assigned_agent": "web-testing-agent",
            "provider": "openrouter",
            "model": "anthropic/claude-sonnet-4",
        },
    )
    assert created.status_code == 201, created.data
    assert created.data["provider"] == "openrouter"
    assert created.data["model"] == "anthropic/claude-sonnet-4"

    url = f"/api/engagements/task-eng/tasks/{created.data['id']}/"
    updated = client.patch(
        url,
        {"provider": "openai_compatible", "model": "gpt-4o-mini"},
        format="json",
    )
    assert updated.status_code == 200, updated.data
    assert updated.data["provider"] == "openai_compatible"
    assert updated.data["model"] == "gpt-4o-mini"

    invalid = client.patch(url, {"provider": "bogus"}, format="json")
    assert invalid.status_code == 400
    audit = EngagementAuditEvent.objects.filter(
        engagement=engagement,
        action=EngagementAuditEvent.Action.TASK_UPDATED,
        target_id=created.data["id"],
    ).order_by("-created_at").first()
    assert "provider" in audit.details["after"]
