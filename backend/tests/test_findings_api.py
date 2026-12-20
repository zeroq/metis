import pytest
from apps.agents.models import AgentMessage
from apps.engagements.models import Engagement, EngagementAuditEvent, EngagementMembership
from apps.events.models import Event
from apps.findings import services
from apps.findings.models import Finding, FindingChallenge, FindingTransition
from apps.targets import services as target_services
from apps.tasks.models import Task
from django.contrib.auth import get_user_model
from rest_framework.exceptions import ValidationError
from rest_framework.test import APIClient

User = get_user_model()
pytestmark = pytest.mark.django_db


@pytest.fixture
def people():
    return {
        name: User.objects.create_user(username=name, password="pw")
        for name in ("lead", "operator", "reviewer", "observer", "outsider", "staff")
    }


@pytest.fixture
def engagement(people):
    eng = Engagement.objects.create(
        slug="finding-eng",
        name="Finding Engagement",
        status=Engagement.Status.ACTIVE,
        created_by=people["lead"],
    )
    for name, role in (
        ("operator", "OPERATOR"),
        ("reviewer", "REVIEWER"),
        ("observer", "OBSERVER"),
    ):
        EngagementMembership.objects.create(
            engagement=eng, user=people[name], role=role
        )
    return eng


def _setup_links(people, engagement):
    task = Task.objects.create(engagement=engagement, title="Validate finding")
    target, _ = target_services.discover_target(
        engagement=engagement,
        actor=people["operator"],
        data={"kind": "DOMAIN", "identifier": "app.finding.local"},
    )
    endpoint, _ = target_services.discover_endpoint(
        engagement=engagement,
        actor=people["operator"],
        data={
            "target_id": target.id,
            "method": "GET",
            "scheme": "https",
            "host": "app.finding.local",
            "path": "/admin",
        },
    )
    return task, target, endpoint


def test_finding_create_links_severity_confidence_and_audit(
    people, engagement, metis_repos
):
    task, target, endpoint = _setup_links(people, engagement)
    client = APIClient()
    client.force_authenticate(user=people["operator"])
    created = client.post(
        "/api/engagements/finding-eng/findings/",
        {
            "title": "Exposed admin panel",
            "description": "Admin panel reachable without VPN.",
            "severity": "HIGH",
            "confidence": "LOW",
            "target_id": str(target.id),
            "endpoint_id": str(endpoint.id),
            "task_ids": [str(task.id)],
            "metadata": {"source": "browser"},
        },
        format="json",
    )
    assert created.status_code == 201, created.data
    body = created.data
    assert body["status"] == "NEW"
    assert body["severity"] == "HIGH"
    assert body["confidence"] == "LOW"
    assert body["target_id"] == str(target.id)
    assert body["endpoint_id"] == str(endpoint.id)
    assert body["task_ids"] == [str(task.id)]
    assert body["reported_by"] == "operator"
    assert len(body["transitions"]) == 1
    assert body["transitions"][0]["from_status"] == ""
    assert body["transitions"][0]["to_status"] == "NEW"

    finding = Finding.objects.get(id=body["id"])
    assert finding.reported_by == people["operator"]
    assert FindingTransition.objects.filter(finding=finding).count() == 1
    audit = EngagementAuditEvent.objects.get(
        engagement=engagement,
        action=EngagementAuditEvent.Action.FINDING_CREATED,
        target_id=str(finding.id),
    )
    assert audit.actor == people["operator"]
    assert audit.details["finding"]["severity"] == "HIGH"
    event = Event.objects.get(
        engagement=engagement, event_type="finding.created", finding_id=finding.id
    )
    assert event.correlation_id == audit.correlation_id
    message = AgentMessage.objects.get(
        engagement=engagement,
        message_type=AgentMessage.MessageType.FINDING_CREATED,
        finding_id=finding.id,
    )
    assert message.payload["summary"] == "Created finding 'Exposed admin panel'."

    # Invalid links and field validation.
    other = Engagement.objects.create(
        slug="other-finding-eng", name="Other", created_by=people["lead"]
    )
    other_target, _ = target_services.discover_target(
        engagement=other,
        actor=people["lead"],
        data={"kind": "DOMAIN", "identifier": "other.finding.local"},
    )
    other_endpoint, _ = target_services.discover_endpoint(
        engagement=other,
        actor=people["lead"],
        data={"target_id": other_target.id, "path": "/x"},
    )
    other_task = Task.objects.create(engagement=other, title="Other")
    for payload in (
        {"title": "  "},
        {"title": "x", "severity": "NOPE"},
        {"title": "x", "confidence": "NOPE"},
        {"title": "x", "target_id": str(other_target.id)},
        {"title": "x", "endpoint_id": str(other_endpoint.id)},
        {"title": "x", "task_ids": [str(other_task.id)]},
    ):
        response = client.post(
            "/api/engagements/finding-eng/findings/", payload, format="json"
        )
        assert response.status_code == 400, payload

    # Permissions and hidden engagement.
    for name in ("reviewer", "observer"):
        client.force_authenticate(user=people[name])
        assert (
            client.get("/api/engagements/finding-eng/findings/").status_code == 200
        )
        if name == "observer":
            denied = client.post(
                "/api/engagements/finding-eng/findings/",
                {"title": "Observer finding"},
                format="json",
            )
            assert denied.status_code == 403
    client.force_authenticate(user=people["outsider"])
    assert client.get("/api/engagements/finding-eng/findings/").status_code == 404
    assert (
        client.post(
            "/api/engagements/finding-eng/findings/",
            {"title": "Outsider finding"},
            format="json",
        ).status_code
        == 404
    )


def test_finding_lifecycle_requires_reviewer_and_validation_evidence(
    people, engagement, metis_repos
):
    task, target, endpoint = _setup_links(people, engagement)
    client = APIClient()
    client.force_authenticate(user=people["operator"])
    finding = client.post(
        "/api/engagements/finding-eng/findings/",
        {
            "title": "SQL injection in search",
            "severity": "CRITICAL",
            "confidence": "MEDIUM",
            "target_id": str(target.id),
            "endpoint_id": str(endpoint.id),
            "task_ids": [str(task.id)],
        },
        format="json",
    ).data
    finding_id = finding["id"]
    base = f"/api/engagements/finding-eng/findings/{finding_id}"

    invalid = client.post(
        base + "/transition/", {"status": "CONFIRMED"}, format="json"
    )
    assert invalid.status_code == 400
    assert "status" in invalid.data

    for status in ("TRIAGE", "NEEDS_EVIDENCE", "VALIDATING"):
        response = client.post(
            base + "/transition/",
            {"status": status, "rationale": f"Moving to {status}."},
            format="json",
        )
        assert response.status_code == 200, (status, response.data)
        assert response.data["status"] == status

    # Operators cannot confirm findings.
    no_evidence = client.post(
        base + "/transition/", {"status": "CONFIRMED"}, format="json"
    )
    assert no_evidence.status_code == 403

    client.force_authenticate(user=people["reviewer"])
    missing_evidence = client.post(
        base + "/transition/", {"status": "CONFIRMED"}, format="json"
    )
    assert missing_evidence.status_code == 400
    assert "linked validation evidence" in str(missing_evidence.data)

    # Capture supporting evidence linked to the finding, then confirm.
    client.force_authenticate(user=people["operator"])
    evidence = client.post(
        "/api/engagements/finding-eng/evidence/",
        {
            "text": "HTTP/1.1 500 UNION SELECT response",
            "finding_id": finding_id,
            "endpoint_id": str(endpoint.id),
            "target_id": str(target.id),
            "task_id": str(task.id),
        },
        format="json",
    )
    assert evidence.status_code == 201, evidence.data
    assert evidence.data["finding_id"] == finding_id

    client.force_authenticate(user=people["reviewer"])
    confirmed = client.post(
        base + "/transition/",
        {
            "status": "CONFIRMED",
            "rationale": "Reproduced twice with independent payloads.",
        },
        format="json",
    )
    assert confirmed.status_code == 200, confirmed.data
    assert confirmed.data["status"] == "CONFIRMED"
    assert confirmed.data["reviewed_by"] == "reviewer"
    assert confirmed.data["reviewed_at"] is not None
    assert confirmed.data["evidence_ids"] == [evidence.data["id"]]
    assert confirmed.data["severity"] == "CRITICAL"
    assert confirmed.data["confidence"] == "MEDIUM"

    history = client.get(base + "/transitions/")
    assert history.status_code == 200
    assert [row["to_status"] for row in history.data] == [
        "CONFIRMED",
        "VALIDATING",
        "NEEDS_EVIDENCE",
        "TRIAGE",
        "NEW",
    ]
    assert history.data[0]["actor"] == "reviewer"
    assert history.data[0]["rationale"] == "Reproduced twice with independent payloads."
    assert EngagementAuditEvent.objects.filter(
        engagement=engagement,
        action=EngagementAuditEvent.Action.FINDING_TRANSITIONED,
        target_id=finding_id,
    ).count() >= 4
    assert Event.objects.filter(
        engagement=engagement, event_type="finding.transitioned", finding_id=finding_id
    ).count() >= 4
    assert AgentMessage.objects.filter(
        engagement=engagement,
        message_type=AgentMessage.MessageType.VALIDATION_RESULT,
        finding_id=finding_id,
    ).exists()

    # Reviewer can preserve a false positive with rationale; nothing is deleted.
    client.force_authenticate(user=people["lead"])
    observed = services.transition_finding(
        finding=Finding.objects.get(id=finding_id),
        actor=people["lead"],
        to_status="NEEDS_HUMAN_REVIEW",
        rationale="Re-open for false positive review.",
    )
    false_positive = client.post(
        base + "/transition/",
        {
            "status": "FALSE_POSITIVE",
            "rationale": "WAF blocks exploit in production configuration.",
        },
        format="json",
    )
    assert false_positive.status_code == 200, false_positive.data
    assert false_positive.data["status"] == "FALSE_POSITIVE"
    assert Finding.objects.filter(id=finding_id).exists()
    latest_audit = EngagementAuditEvent.objects.filter(
        engagement=engagement,
        action=EngagementAuditEvent.Action.FINDING_TRANSITIONED,
        target_id=finding_id,
    ).first()
    assert latest_audit.rationale == "WAF blocks exploit in production configuration."
    assert str(observed.id) == finding_id

    # Observer/outsider authorization.
    client.force_authenticate(user=people["observer"])
    assert (
        client.post(
            base + "/transition/", {"status": "TRIAGE"}, format="json"
        ).status_code
        == 403
    )
    client.force_authenticate(user=people["outsider"])
    assert (
        client.post(
            base + "/transition/", {"status": "TRIAGE"}, format="json"
        ).status_code
        == 404
    )


def test_finding_duplicates_and_challenge_workflow(people, engagement, metis_repos):
    client = APIClient()
    client.force_authenticate(user=people["operator"])
    first = client.post(
        "/api/engagements/finding-eng/findings/",
        {"title": "First finding", "severity": "MEDIUM", "confidence": "HIGH"},
        format="json",
    ).data
    second = client.post(
        "/api/engagements/finding-eng/findings/",
        {"title": "Duplicate finding", "severity": "LOW", "confidence": "LOW"},
        format="json",
    ).data
    missing_reference = client.post(
        f"/api/engagements/finding-eng/findings/{second['id']}/transition/",
        {"status": "TRIAGE"},
        format="json",
    )
    assert missing_reference.status_code == 200
    duplicate_without_ref = client.post(
        f"/api/engagements/finding-eng/findings/{second['id']}/transition/",
        {"status": "DUPLICATE"},
        format="json",
    )
    assert duplicate_without_ref.status_code == 400
    assert "duplicate_of_id" in duplicate_without_ref.data

    duplicate = client.post(
        f"/api/engagements/finding-eng/findings/{second['id']}/transition/",
        {
            "status": "DUPLICATE",
            "duplicate_of_id": first["id"],
            "rationale": "Same root cause as first finding.",
        },
        format="json",
    )
    assert duplicate.status_code == 200, duplicate.data
    assert duplicate.data["duplicate_of_id"] == first["id"]
    assert duplicate.data["duplicate_ids"] == []

    first_detail = client.get(
        f"/api/engagements/finding-eng/findings/{first['id']}/"
    )
    assert first_detail.data["duplicate_ids"] == [second["id"]]

    # Moving the canonical finding to duplicate the other creates a cycle.
    client.force_authenticate(user=people["lead"])
    client.post(
        f"/api/engagements/finding-eng/findings/{first['id']}/transition/",
        {"status": "TRIAGE"},
        format="json",
    )
    cycle = client.post(
        f"/api/engagements/finding-eng/findings/{first['id']}/transition/",
        {
            "status": "DUPLICATE",
            "duplicate_of_id": second["id"],
        },
        format="json",
    )
    assert cycle.status_code == 400
    assert "cycle" in str(cycle.data).lower()

    challenge = client.post(
        f"/api/engagements/finding-eng/findings/{first['id']}/challenges/",
        {
            "message": "Reproduction is missing a request/response pair.",
            "agent_name": "reviewer-agent",
        },
        format="json",
    )
    assert challenge.status_code == 201, challenge.data
    assert challenge.data["status"] == "OPEN"
    challenge_id = challenge.data["id"]

    evidence_request = client.post(
        f"/api/engagements/finding-eng/findings/{first['id']}/challenges/",
        {
            "kind": "EVIDENCE_REQUEST",
            "message": "Capture the raw HTTP response body.",
        },
        format="json",
    )
    assert evidence_request.status_code == 201, evidence_request.data
    assert evidence_request.data["kind"] == "EVIDENCE_REQUEST"
    assert AgentMessage.objects.filter(
        engagement=engagement,
        finding_id=first["id"],
        message_type=AgentMessage.MessageType.CHALLENGE,
    ).exists()
    assert AgentMessage.objects.filter(
        engagement=engagement,
        finding_id=first["id"],
        message_type=AgentMessage.MessageType.EVIDENCE_REQUEST,
    ).exists()

    listed = client.get(
        f"/api/engagements/finding-eng/findings/{first['id']}/challenges/"
    )
    assert listed.status_code == 200
    assert len(listed.data) == 2

    client.force_authenticate(user=people["reviewer"])
    resolved = client.post(
        f"/api/engagements/finding-eng/findings/{first['id']}/challenges/{challenge_id}/resolve/",
        {
            "resolution": "Added the missing request/response evidence.",
            "status": "RESOLVED",
        },
        format="json",
    )
    assert resolved.status_code == 200, resolved.data
    assert resolved.data["status"] == "RESOLVED"
    assert resolved.data["resolved_by"] == "reviewer"
    assert resolved.data["resolved_at"] is not None

    twice = client.post(
        f"/api/engagements/finding-eng/findings/{first['id']}/challenges/{challenge_id}/resolve/",
        {"resolution": "Again"},
        format="json",
    )
    assert twice.status_code == 400

    assert FindingChallenge.objects.filter(finding_id=first["id"]).count() == 2
    assert EngagementAuditEvent.objects.filter(
        engagement=engagement,
        action=EngagementAuditEvent.Action.FINDING_CHALLENGED,
        target_id=first["id"],
    ).count() == 2
    assert EngagementAuditEvent.objects.filter(
        engagement=engagement,
        action=EngagementAuditEvent.Action.FINDING_CHALLENGE_RESOLVED,
        target_id=first["id"],
    ).exists()

    # Filters and update.
    client.force_authenticate(user=people["operator"])
    filtered = client.get(
        "/api/engagements/finding-eng/findings/?severity=MEDIUM&confidence=HIGH"
    )
    assert filtered.status_code == 200
    assert [row["id"] for row in filtered.data["results"]] == [first["id"]]
    assert (
        client.get(
            "/api/engagements/finding-eng/findings/?status=BOGUS"
        ).status_code
        == 400
    )
    updated = client.patch(
        f"/api/engagements/finding-eng/findings/{first['id']}/",
        {"description": "Expanded description", "metadata": {"ticket": "P-1"}},
        format="json",
    )
    assert updated.status_code == 200, updated.data
    assert updated.data["description"] == "Expanded description"
    assert updated.data["metadata"] == {"ticket": "P-1"}


def test_finding_service_rejects_cross_engagement_duplicates(people, engagement):
    other = Engagement.objects.create(
        slug="dup-other-eng", name="Other", created_by=people["lead"]
    )
    first = Finding.objects.create(engagement=engagement, title="A")
    other_finding = Finding.objects.create(engagement=other, title="B")
    with pytest.raises(ValidationError):
        services.transition_finding(
            finding=first,
            actor=people["lead"],
            to_status="DUPLICATE",
            duplicate_of=other_finding,
        )
    assert Finding.objects.filter(pk=first.pk).exists()
