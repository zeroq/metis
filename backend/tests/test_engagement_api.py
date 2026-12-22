import pytest
from apps.events.models import Event
from apps.engagements.models import (
    Engagement,
    EngagementAuditEvent,
    EngagementMembership,
    ScopeRule,
)
from apps.tasks.models import Task
from django.contrib.auth import get_user_model
from rest_framework.test import APIClient

User = get_user_model()

pytestmark = pytest.mark.django_db


@pytest.fixture
def users():
    return {
        "lead": User.objects.create_user(username="lead"),
        "operator": User.objects.create_user(username="operator"),
        "reviewer": User.objects.create_user(username="reviewer"),
        "observer": User.objects.create_user(username="observer"),
        "outsider": User.objects.create_user(username="outsider"),
        "staff": User.objects.create_user(username="staff", is_staff=True),
    }


@pytest.fixture
def client():
    return APIClient()


def _create_via_api(client, user):
    client.force_authenticate(user=user)
    response = client.post(
        "/api/engagements/",
        {
            "slug": "acme-web",
            "name": "Acme Web Assessment",
            "description": "Authorized test engagement.",
            "status": Engagement.Status.ACTIVE,
            "allowed_tools": ["httpx"],
        },
        format="json",
    )
    assert response.status_code == 201, response.data
    return Engagement.objects.get(slug="acme-web")


def test_create_engagement_writes_git_document_and_audit(client, users, metis_repos):
    engagement = _create_via_api(client, users["lead"])

    assert engagement.created_by == users["lead"]
    assert engagement.memberships.get().role == "LEAD"
    assert len(engagement.git_commit_hash) == 40

    from apps.gitstore.service import GitStoreService

    service = GitStoreService(repo_root=metis_repos["git"])
    text = service.read_text("engagements/acme-web/engagement.yaml")
    assert "slug: acme-web" in text
    assert "status: ACTIVE" in text
    assert "username: lead" in text
    assert "git_commit_hash" not in text

    event = EngagementAuditEvent.objects.get(
        engagement=engagement,
        action=EngagementAuditEvent.Action.ENGAGEMENT_CREATED,
    )
    assert event.actor == users["lead"]
    assert event.details["git_commit_hash"] == engagement.git_commit_hash


def test_engagement_creation_requires_authentication(client, users, metis_repos):
    response = client.post(
        "/api/engagements/",
        {"slug": "anon", "name": "Anon"},
        format="json",
    )
    assert response.status_code in (401, 403)
    assert not Engagement.objects.exists()

    anonymous = Engagement.objects.create(
        slug="private",
        name="Private",
        created_by=users["lead"],
    )
    response = client.get(f"/api/engagements/{anonymous.slug}/")
    assert response.status_code in (401, 403)


def test_engagement_list_is_scoped_to_memberships_and_staff(client, users, metis_repos):
    lead = users["lead"]
    engagement = _create_via_api(client, lead)
    EngagementMembership.objects.create(
        engagement=engagement, user=users["operator"], role="OPERATOR"
    )

    client.force_authenticate(user=users["operator"])
    assert client.get("/api/engagements/").data["results"][0]["slug"] == "acme-web"

    client.force_authenticate(user=users["outsider"])
    assert client.get("/api/engagements/").data["results"] == []
    assert client.get("/api/engagements/acme-web/").status_code == 404

    client.force_authenticate(user=users["staff"])
    assert client.get("/api/engagements/").data["results"][0]["slug"] == "acme-web"
    assert client.get("/api/engagements/acme-web/").status_code == 200


def test_only_leads_and_creators_can_update_or_archive(client, users, metis_repos):
    lead = users["lead"]
    engagement = _create_via_api(client, lead)
    EngagementMembership.objects.create(
        engagement=engagement, user=users["operator"], role="OPERATOR"
    )
    EngagementMembership.objects.create(
        engagement=engagement, user=users["reviewer"], role="REVIEWER"
    )

    for actor in (users["operator"], users["reviewer"]):
        client.force_authenticate(user=actor)
        response = client.patch(
            "/api/engagements/acme-web/", {"name": "Changed"}, format="json"
        )
        assert response.status_code == 403
        assert client.delete("/api/engagements/acme-web/").status_code == 403

    client.force_authenticate(user=users["outsider"])
    assert client.get("/api/engagements/acme-web/").status_code == 404
    assert (
        client.patch(
            "/api/engagements/acme-web/", {"name": "Nope"}, format="json"
        ).status_code
        == 404
    )

    client.force_authenticate(user=users["lead"])
    response = client.patch(
        "/api/engagements/acme-web/",
        {"name": "Acme Web Retest", "status": Engagement.Status.PAUSED},
        format="json",
    )
    assert response.status_code == 200, response.data
    engagement.refresh_from_db()
    assert engagement.name == "Acme Web Retest"
    assert engagement.status == Engagement.Status.PAUSED

    actions = list(
        EngagementAuditEvent.objects.filter(engagement=engagement)
        .order_by("created_at")
        .values_list("action", flat=True)
    )
    assert len(actions) == 3
    assert set(actions) == {
        EngagementAuditEvent.Action.ENGAGEMENT_CREATED,
        EngagementAuditEvent.Action.ENGAGEMENT_UPDATED,
        EngagementAuditEvent.Action.ENGAGEMENT_STATUS_CHANGED,
    }

    response = client.delete("/api/engagements/acme-web/")
    assert response.status_code == 204
    engagement.refresh_from_db()
    assert engagement.status == Engagement.Status.ARCHIVED
    assert EngagementAuditEvent.objects.filter(
        engagement=engagement,
        action=EngagementAuditEvent.Action.ENGAGEMENT_ARCHIVED,
    ).exists()


def test_engagement_does_not_allow_slug_change_or_invalid_policy(client, users, metis_repos):
    _create_via_api(client, users["lead"])
    client.force_authenticate(user=users["lead"])

    response = client.patch(
        "/api/engagements/acme-web/", {"slug": "new-slug"}, format="json"
    )
    assert response.status_code == 400
    assert "slug" in response.data

    for bad_policy in (
        {"unknown_key": 1},
        {"max_timeout_seconds": 0},
        {"max_timeout_seconds": True},
        {"max_cpus": 0},
        {"allowed_kinds": ["fastapi"]},
        {"require_isolation": "yes"},
    ):
        response = client.patch(
            "/api/engagements/acme-web/",
            {"execution_policy": bad_policy},
            format="json",
        )
        assert response.status_code == 400, bad_policy

    response = client.patch(
        "/api/engagements/acme-web/",
        {"execution_policy": {"max_timeout_seconds": 30, "require_isolation": True}},
        format="json",
    )
    assert response.status_code == 200, response.data
    assert response.data["execution_policy"] == {
        "max_timeout_seconds": 30,
        "require_isolation": True,
    }


def test_scope_rule_crud_is_git_backed_audited_and_authorized(client, users, metis_repos):
    _create_via_api(client, users["lead"])
    EngagementMembership.objects.create(
        engagement=Engagement.objects.get(slug="acme-web"),
        user=users["operator"],
        role="OPERATOR",
    )
    engagement = Engagement.objects.get(slug="acme-web")
    client.force_authenticate(user=users["lead"])

    response = client.post(
        "/api/engagements/acme-web/scope-rules/",
        {
            "rule_type": "ALLOW",
            "target_kind": "DOMAIN",
            "pattern": " App.Example.Local ",
            "notes": "Primary web app",
        },
        format="json",
    )
    assert response.status_code == 201, response.data
    rule_id = response.data["id"]
    rule = ScopeRule.objects.get(id=rule_id)
    assert rule.pattern == "app.example.local"
    assert rule.added_by == users["lead"]

    response = client.post(
        "/api/engagements/acme-web/scope-rules/",
        {
            "rule_type": "EXCLUDE",
            "target_kind": "CIDR",
            "pattern": "10.0.0.0/24",
        },
        format="json",
    )
    assert response.status_code == 201, response.data

    # Duplicate rule rejected.
    response = client.post(
        "/api/engagements/acme-web/scope-rules/",
        {
            "rule_type": "ALLOW",
            "target_kind": "DOMAIN",
            "pattern": "app.example.local",
        },
        format="json",
    )
    assert response.status_code == 400
    assert "pattern" in response.data

    # Invalid patterns rejected.
    for kind, pattern in (
        ("DOMAIN", "https://app.example.local"),
        ("DOMAIN", "app example.local"),
        ("CIDR", "10.0.0.1/24"),
        ("URL_PREFIX", "ftp://app.example.local"),
        ("URL_PREFIX", "http://app.example.local\n--flag"),
    ):
        response = client.post(
            "/api/engagements/acme-web/scope-rules/",
            {"rule_type": "ALLOW", "target_kind": kind, "pattern": pattern},
            format="json",
        )
        assert response.status_code == 400, (kind, pattern)

    # Operator cannot mutate scope.
    client.force_authenticate(user=users["operator"])
    assert client.get("/api/engagements/acme-web/scope-rules/").status_code == 200
    response = client.patch(
        f"/api/engagements/acme-web/scope-rules/{rule_id}/",
        {"notes": "operator edit"},
        format="json",
    )
    assert response.status_code == 403
    assert (
        client.delete(f"/api/engagements/acme-web/scope-rules/{rule_id}/").status_code
        == 403
    )

    # Lead can update and delete.
    client.force_authenticate(user=users["lead"])
    response = client.patch(
        f"/api/engagements/acme-web/scope-rules/{rule_id}/",
        {"pattern": "api.example.local", "notes": "Renamed"},
        format="json",
    )
    assert response.status_code == 200, response.data
    assert response.data["pattern"] == "api.example.local"
    rule.refresh_from_db()
    assert rule.notes == "Renamed"

    response = client.delete(f"/api/engagements/acme-web/scope-rules/{rule_id}/")
    assert response.status_code == 204
    assert not ScopeRule.objects.filter(id=rule_id).exists()

    events = list(
        EngagementAuditEvent.objects.filter(engagement=engagement)
        .exclude(action=EngagementAuditEvent.Action.ENGAGEMENT_CREATED)
        .order_by("created_at")
    )
    scope_events = [
        event for event in events if event.action.startswith("SCOPE_RULE_")
    ]
    assert [event.action for event in scope_events] == [
        EngagementAuditEvent.Action.SCOPE_RULE_ADDED,
        EngagementAuditEvent.Action.SCOPE_RULE_ADDED,
        EngagementAuditEvent.Action.SCOPE_RULE_UPDATED,
        EngagementAuditEvent.Action.SCOPE_RULE_DELETED,
    ]
    assert all(event.actor == users["lead"] for event in scope_events)
    updated = scope_events[2]
    assert updated.details["before"]["pattern"] == "app.example.local"
    assert updated.details["after"]["pattern"] == "api.example.local"
    assert len(updated.details["git_commit_hash"]) == 40

    # Active scope additions/updates enqueue recon work automatically.
    task_events = [
        event
        for event in events
        if event.action == EngagementAuditEvent.Action.TASK_CREATED
    ]
    assert len(task_events) == 2
    assert Task.objects.filter(
        engagement=engagement,
        assigned_agent="recon-agent",
        metadata__source="engagement_scope_kickoff",
    ).count() == 2

    from apps.gitstore.service import GitStoreService

    doc = GitStoreService(repo_root=metis_repos["git"]).read_text(
        "engagements/acme-web/engagement.yaml"
    )
    assert "app.example.local" not in doc
    assert "10.0.0.0/24" in doc

    # Audit endpoint is readable by members and hidden from outsiders.
    response = client.get("/api/engagements/acme-web/audit-events/")
    assert response.status_code == 200
    assert response.data["count"] >= 5
    client.force_authenticate(user=users["outsider"])
    assert client.get("/api/engagements/acme-web/audit-events/").status_code == 404


def test_staff_can_manage_any_engagement(client, users, metis_repos):
    _create_via_api(client, users["lead"])
    client.force_authenticate(user=users["staff"])

    response = client.post(
        "/api/engagements/acme-web/scope-rules/",
        {"rule_type": "ALLOW", "target_kind": "URL_PREFIX", "pattern": "https://acme.example.local/app"},
        format="json",
    )
    assert response.status_code == 201, response.data
    event = EngagementAuditEvent.objects.filter(
        action=EngagementAuditEvent.Action.SCOPE_RULE_ADDED
    ).get()
    assert event.actor == users["staff"]
