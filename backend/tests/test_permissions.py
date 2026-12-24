import pytest
from apps.accounts.permissions import (
    ALL_CAPABILITIES,
    Capability,
    accessible_engagements,
    can_contribute_evidence,
    can_generate_reports,
    can_manage_engagement,
    can_manage_scope,
    can_manage_tasks,
    can_read_audit,
    can_propose_knowledge,
    can_read_evidence,
    can_review_findings,
    can_review_knowledge,
    get_engagement_capabilities,
    has_engagement_access,
    has_engagement_capability,
)
from apps.engagements.models import Engagement, EngagementMembership
from django.contrib.auth import get_user_model
from django.contrib.auth.models import AnonymousUser
from rest_framework.test import APIClient

User = get_user_model()

pytestmark = pytest.mark.django_db


@pytest.fixture
def people():
    users = {
        name: User.objects.create_user(username=name, password="pw")
        for name in (
            "creator",
            "lead",
            "operator",
            "reviewer",
            "observer",
            "outsider",
            "inactive",
        )
    }
    users["staff"] = User.objects.create_user(
        username="staff", password="pw", is_staff=True
    )
    users["inactive"].is_active = False
    users["inactive"].save(update_fields=["is_active"])
    return users


@pytest.fixture
def engagement(people):
    eng = Engagement.objects.create(
        slug="permission-eng",
        name="Permission Engagement",
        status=Engagement.Status.ACTIVE,
        created_by=people["creator"],
    )
    for name, role in (
        ("lead", "LEAD"),
        ("operator", "OPERATOR"),
        ("reviewer", "REVIEWER"),
        ("observer", "OBSERVER"),
        ("inactive", "LEAD"),
    ):
        EngagementMembership.objects.create(
            engagement=eng, user=people[name], role=role
        )
    return eng


def test_engagement_role_capability_matrix(people, engagement):
    expected = {
        "creator": set(ALL_CAPABILITIES),
        "staff": set(ALL_CAPABILITIES),
        "lead": set(ALL_CAPABILITIES),
        "operator": {
            Capability.VIEW_ENGAGEMENT,
            Capability.READ_AUDIT,
            Capability.READ_EVIDENCE,
            Capability.CAPTURE_EVIDENCE,
            Capability.MANAGE_TASKS,
            Capability.MANAGE_TARGETS,
            Capability.MANAGE_FINDINGS,
            Capability.GENERATE_REPORTS,
            Capability.PROPOSE_KNOWLEDGE,
        },
        "reviewer": {
            Capability.VIEW_ENGAGEMENT,
            Capability.READ_AUDIT,
            Capability.READ_EVIDENCE,
            Capability.REVIEW_FINDINGS,
            Capability.REVIEW_REPORTS,
            Capability.RELEASE_REPORTS,
            Capability.PROPOSE_KNOWLEDGE,
            Capability.REVIEW_KNOWLEDGE,
        },
        "observer": {
            Capability.VIEW_ENGAGEMENT,
            Capability.READ_AUDIT,
            Capability.READ_EVIDENCE,
        },
        "outsider": set(),
        "inactive": set(),
    }
    for name, capabilities in expected.items():
        user = people[name]
        assert get_engagement_capabilities(user, engagement) == capabilities, name
        assert has_engagement_access(user, engagement) == (
            Capability.VIEW_ENGAGEMENT in capabilities
        ), name
        assert can_manage_engagement(user, engagement) == (
            Capability.MANAGE_ENGAGEMENT in capabilities
        ), name
        assert can_manage_scope(user, engagement) == (
            Capability.MANAGE_SCOPE in capabilities
        ), name
        assert can_read_audit(user, engagement) == (
            Capability.READ_AUDIT in capabilities
        ), name
        assert can_read_evidence(user, engagement) == (
            Capability.READ_EVIDENCE in capabilities
        ), name
        assert can_contribute_evidence(user, engagement) == (
            Capability.CAPTURE_EVIDENCE in capabilities
        ), name
        assert can_manage_tasks(user, engagement) == (
            Capability.MANAGE_TASKS in capabilities
        ), name
        assert can_review_findings(user, engagement) == (
            Capability.REVIEW_FINDINGS in capabilities
        ), name
        assert can_generate_reports(user, engagement) == (
            Capability.GENERATE_REPORTS in capabilities
        ), name
        assert can_propose_knowledge(user, engagement) == (
            Capability.PROPOSE_KNOWLEDGE in capabilities
        ), name
        assert can_review_knowledge(user, engagement) == (
            Capability.REVIEW_KNOWLEDGE in capabilities
        ), name

    assert get_engagement_capabilities(AnonymousUser(), engagement) == frozenset()
    assert not has_engagement_access(AnonymousUser(), engagement)
    assert not can_manage_engagement(None, engagement)


def test_accessible_engagements_queryset_is_role_and_staff_aware(people, engagement):
    visible = ("creator", "staff", "lead", "operator", "reviewer", "observer")
    hidden = ("outsider", "inactive")

    for name in visible:
        assert accessible_engagements(people[name]).filter(pk=engagement.pk).exists(), name
    for name in hidden:
        assert not accessible_engagements(people[name]).filter(pk=engagement.pk).exists(), name
    assert not accessible_engagements(AnonymousUser()).exists()


def test_future_websocket_connect_and_message_checks_use_capability_service(
    people, engagement
):
    # WebSocket consumers do not exist yet, but their connect/message checks
    # must call the same capability service rather than duplicating role logic.
    observer = people["observer"]
    operator = people["operator"]
    reviewer = people["reviewer"]

    assert has_engagement_capability(
        observer, engagement, Capability.VIEW_ENGAGEMENT
    )
    assert not has_engagement_capability(
        observer, engagement, Capability.CAPTURE_EVIDENCE
    )
    assert has_engagement_capability(
        operator, engagement, Capability.CAPTURE_EVIDENCE
    )
    assert not has_engagement_capability(
        operator, engagement, Capability.REVIEW_FINDINGS
    )
    assert has_engagement_capability(
        reviewer, engagement, Capability.REVIEW_FINDINGS
    )
    assert not has_engagement_capability(
        people["outsider"], engagement, Capability.VIEW_ENGAGEMENT
    )


def test_api_enforces_role_matrix_across_all_engagement_resources(
    people, engagement, metis_repos
):
    client = APIClient()
    base = f"/api/engagements/{engagement.slug}"
    members = ("creator", "staff", "lead", "operator", "reviewer", "observer")
    managers = ("creator", "staff", "lead")
    denied_managers = ("operator", "reviewer", "observer")
    hidden = ("outsider", "inactive")
    evidence_capturers = ("creator", "staff", "lead", "operator")
    denied_capturers = ("reviewer", "observer")

    # Read endpoints: all active members and staff; hidden roles get 404.
    for name in members:
        client.force_authenticate(user=people[name])
        listed = client.get("/api/engagements/")
        assert listed.status_code == 200
        assert [row["slug"] for row in listed.data["results"]] == [engagement.slug], name
        for url in (
            base + "/",
            base + "/scope-rules/",
            base + "/audit-events/",
            base + "/evidence/",
        ):
            assert client.get(url).status_code == 200, (name, url)

    for name in hidden:
        client.force_authenticate(user=people[name])
        assert client.get("/api/engagements/").data["results"] == [], name
        for url in (
            base + "/",
            base + "/scope-rules/",
            base + "/audit-events/",
            base + "/evidence/",
        ):
            assert client.get(url).status_code == 404, (name, url)

    # Engagement metadata mutation: creator/lead/staff only.
    for name in managers:
        client.force_authenticate(user=people[name])
        response = client.patch(
            base + "/", {"name": f"Updated by {name}"}, format="json"
        )
        assert response.status_code == 200, (name, response.data)
    for name in denied_managers:
        client.force_authenticate(user=people[name])
        assert (
            client.patch(
                base + "/", {"name": f"Denied {name}"}, format="json"
            ).status_code
            == 403
        ), name
    for name in hidden:
        client.force_authenticate(user=people[name])
        assert (
            client.patch(
                base + "/", {"name": f"Hidden {name}"}, format="json"
            ).status_code
            == 404
        ), name

    # Scope rule creation: creator/lead/staff only.
    lead_rule_id = None
    for name in managers:
        client.force_authenticate(user=people[name])
        response = client.post(
            base + "/scope-rules/",
            {
                "rule_type": "ALLOW",
                "target_kind": "DOMAIN",
                "pattern": f"{name}.example.local",
            },
            format="json",
        )
        assert response.status_code == 201, (name, response.data)
        if name == "lead":
            lead_rule_id = response.data["id"]
    for name in denied_managers:
        client.force_authenticate(user=people[name])
        response = client.post(
            base + "/scope-rules/",
            {
                "rule_type": "ALLOW",
                "target_kind": "DOMAIN",
                "pattern": f"{name}.example.local",
            },
            format="json",
        )
        assert response.status_code == 403, name
    for name in hidden:
        client.force_authenticate(user=people[name])
        response = client.post(
            base + "/scope-rules/",
            {
                "rule_type": "ALLOW",
                "target_kind": "DOMAIN",
                "pattern": f"{name}.example.local",
            },
            format="json",
        )
        assert response.status_code == 404, name

    # Scope rule update/delete requires scope management.
    if lead_rule_id:
        for name in denied_managers + hidden:
            client.force_authenticate(user=people[name])
            expected = 404 if name in hidden else 403
            assert (
                client.patch(
                    f"{base}/scope-rules/{lead_rule_id}/",
                    {"notes": f"denied {name}"},
                    format="json",
                ).status_code
                == expected
            ), name
            assert (
                client.delete(
                    f"{base}/scope-rules/{lead_rule_id}/"
                ).status_code
                == expected
            ), name

    # Evidence capture: creator/lead/staff/operators; denial for reviewer/observer.
    for name in evidence_capturers:
        client.force_authenticate(user=people[name])
        response = client.post(
            base + "/evidence/",
            {"text": f"evidence from {name}"},
            format="json",
        )
        assert response.status_code == 201, (name, response.data)
    for name in denied_capturers:
        client.force_authenticate(user=people[name])
        response = client.post(
            base + "/evidence/",
            {"text": f"denied evidence from {name}"},
            format="json",
        )
        assert response.status_code == 403, name
    for name in hidden:
        client.force_authenticate(user=people[name])
        response = client.post(
            base + "/evidence/",
            {"text": f"hidden evidence from {name}"},
            format="json",
        )
        assert response.status_code == 404, name

    # Archive (DELETE) is a management mutation; verify denial then allow lead.
    for name in denied_managers + hidden:
        client.force_authenticate(user=people[name])
        expected = 404 if name in hidden else 403
        assert client.delete(base + "/").status_code == expected, name
    client.force_authenticate(user=people["lead"])
    assert client.delete(base + "/").status_code == 204
    engagement.refresh_from_db()
    assert engagement.status == Engagement.Status.ARCHIVED
