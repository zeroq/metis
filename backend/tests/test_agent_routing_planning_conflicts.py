"""Message routing, planning orchestration, and conflict detection (#30)."""

import pytest
import uuid
from apps.accounts.permissions import EngagementRole
from apps.agents import conflicts as conflict_services
from apps.agents import planner
from apps.agents import routing
from apps.agents.models import AgentMessage, Conflict, EngagementPlan, MessageRoute
from apps.approvals.models import ApprovalRequest
from apps.engagements.models import Engagement, EngagementMembership
from apps.events.models import Event
from apps.findings.models import Finding
from apps.tasks.models import Task
from django.contrib.auth import get_user_model
from django.utils import timezone
from rest_framework.exceptions import PermissionDenied, ValidationError
from rest_framework.test import APIClient

User = get_user_model()

pytestmark = pytest.mark.django_db


def _people():
    return {
        "lead": User.objects.create_user(username="lead-r", password="pw"),
        "operator": User.objects.create_user(username="operator-r", password="pw"),
        "observer": User.objects.create_user(username="observer-r", password="pw"),
        "outsider": User.objects.create_user(username="outsider-r", password="pw"),
    }


def _engagement(people, slug="route-eng", **kwargs):
    return Engagement.objects.create(
        slug=slug,
        name="Routing Engagement",
        status=Engagement.Status.ACTIVE,
        created_by=people["lead"],
        **kwargs,
    )


def _client_for(person):
    client = APIClient()
    client.force_authenticate(user=person)
    return client


# ---------------------------------------------------------------- routing


def test_should_route_message_recipient_types():
    people = _people()
    eng = _engagement(people)

    msg = AgentMessage.objects.create(
        engagement=eng,
        message_type=AgentMessage.MessageType.OBSERVATION,
        payload={"summary": "broadcast"},
        sender_name="recon-agent",
        recipient_type=AgentMessage.RecipientType.BROADCAST,
    )
    assert routing.should_route_message(msg) is False

    msg = AgentMessage.objects.create(
        engagement=eng,
        message_type=AgentMessage.MessageType.TASK_ASSIGNMENT,
        payload={"task_id": "t-1", "summary": "do work"},
        sender_name="system",
        recipient_type=AgentMessage.RecipientType.ROLE,
        recipient_role="validation",
    )
    assert routing.should_route_message(msg) is True

def test_route_message_creates_deduped_routes_and_decision():
    people = _people()
    eng = _engagement(people)
    msg = AgentMessage.objects.create(
        engagement=eng,
        message_type=AgentMessage.MessageType.TASK_ASSIGNMENT,
        payload={"task_id": "t-1", "summary": "Validate login finding"},
        sender_name="reviewer-agent",
        recipient_type=AgentMessage.RecipientType.ROLE,
        recipient_role="validation",
    )
    routes = routing.route_message(message=msg)
    assert len(routes) == 1
    assert routes[0].recipient_type == "ROLE"
    assert routes[0].recipient == "validation"
    assert routes[0].status == MessageRoute.Status.DISPATCHED
    # Dedupe: same call creates no second route.
    again = routing.route_message(message=msg)
    assert again == routes
    assert Event.objects.filter(
        engagement=eng, event_type="agent.message_routed"
    ).exists()


def test_route_message_mentions_and_human_recipient():
    people = _people()
    eng = _engagement(people)
    msg = AgentMessage.objects.create(
        engagement=eng,
        message_type=AgentMessage.MessageType.QUESTION,
        payload={"question": "Is this in scope?"},
        sender_name="recon-agent",
        recipient_type=AgentMessage.RecipientType.HUMAN,
        recipient="human-operators",
        mentions=["web-testing-agent", "operator"],
    )
    routes = routing.route_message(message=msg)
    recipients = {r.recipient for r in routes}
    assert "web-testing-agent" in recipients
    assert any(r.recipient_type == "HUMAN" for r in routes)


def test_process_message_routes_recovers_unrouted():
    people = _people()
    eng = _engagement(people)
    routed_msg = AgentMessage.objects.create(
        engagement=eng,
        message_type=AgentMessage.MessageType.TASK_ASSIGNMENT,
        payload={"task_id": "t-1", "summary": "task"},
        sender_name="reviewer-agent",
        recipient_type=AgentMessage.RecipientType.ROLE,
        recipient_role="validation",
    )
    skipped_msg = AgentMessage.objects.create(
        engagement=eng,
        message_type=AgentMessage.MessageType.OBSERVATION,
        payload={"summary": "broadcast"},
        sender_name="recon-agent",
        recipient_type=AgentMessage.RecipientType.BROADCAST,
    )
    result = routing.process_message_routes(engagement=eng)
    assert result["routed"] >= 1
    assert MessageRoute.objects.filter(message=routed_msg).exists()


# ---------------------------------------------------------------- planning


def test_create_plan_materializes_tasks_and_approval_steps():
    people = _people()
    eng = _engagement(people)
    plan, created = planner.create_plan(
        engagement=eng,
        actor=people["lead"],
        objective="Validate the login finding end to end.",
        steps=[
            {
                "key": "recon",
                "title": "Recon the login endpoint",
                "assigned_agent": "recon-agent",
                "requires_approval": False,
            },
            {
                "key": "validate",
                "title": "Validate candidate finding",
                "assigned_agent": "validation-agent",
                "depends_on": ["recon"],
                "requires_approval": True,
                "approval_reason": "Intrusive validation needs sign-off.",
            },
        ],
        idempotency_key="plan:juiceshop-login:001",
    )
    assert created is True
    assert plan.steps.count() == 2
    recon_step = plan.steps.get(key="recon")
    assert recon_step.status == "QUEUED"
    assert recon_step.task is not None
    assert recon_step.task.status == Task.Status.QUEUED

    validate_step = plan.steps.get(key="validate")
    assert validate_step.status == "WAITING_FOR_APPROVAL"
    assert validate_step.task.status == Task.Status.WAITING_FOR_APPROVAL
    assert Event.objects.filter(
        engagement=eng, event_type="plan.created"
    ).exists()
    assert Event.objects.filter(
        engagement=eng, event_type="plan.step_enqueued"
    ).count() == 2

    # Idempotent: same key returns existing plan.
    plan_again, created_again = planner.create_plan(
        engagement=eng,
        actor=people["lead"],
        objective="Validate the login finding end to end.",
        steps=[],
        idempotency_key="plan:juiceshop-login:001",
    )
    assert created_again is False
    assert plan_again.id == plan.id


def test_plan_rejects_cycles_and_unknown_deps():
    people = _people()
    eng = _engagement(people)
    with pytest.raises(ValidationError):
        planner.create_plan(
            engagement=eng,
            actor=people["lead"],
            objective="Bad plan.",
            steps=[
                {"key": "a", "title": "A", "assigned_agent": "recon-agent", "depends_on": ["b"]},
                {"key": "b", "title": "B", "assigned_agent": "web-testing-agent", "depends_on": ["a"]},
            ],
        )


def test_plan_approval_resumes_only_gated_step():
    people = _people()
    eng = _engagement(people)
    plan, _ = planner.create_plan(
        engagement=eng,
        actor=people["lead"],
        objective="Approval checkpoint plan.",
        steps=[
            {"key": "first", "title": "First", "assigned_agent": "recon-agent", "requires_approval": False},
            {"key": "second", "title": "Second", "assigned_agent": "validation-agent", "depends_on": ["first"], "requires_approval": True},
        ],
    )
    second_step = plan.steps.get(key="second")
    approval_id = second_step.metadata.get("approval_request_id")
    approval_obj = ApprovalRequest.objects.get(pk=approval_id)
    from apps.approvals import services as approval_services

    approval_services.decide_approval_request(
        approval_request=approval_obj,
        actor=people["lead"],
        decision="APPROVED",
        rationale="Sign off on validation step.",
    )
    planner.resolve_plan_step_approval(approval=approval_obj, actor=people["lead"])
    second_step.refresh_from_db()
    second_step.task.refresh_from_db()
    assert second_step.status == "QUEUED"
    assert second_step.task.status == Task.Status.QUEUED
    # First step was NOT touched by this approval resolution.
    assert plan.steps.get(key="first").status == "QUEUED"


# ---------------------------------------------------------------- conflicts


def _finding(people, eng):
    return Finding.objects.create(
        engagement=eng,
        title="Candidate finding",
        description="Candidate.",
        severity="HIGH",
        confidence="MEDIUM",
        status="VALIDATING",
        reported_by=people["lead"],
        reported_by_name="validation-agent",
    )


def test_detect_validation_conflict_escalates():
    people = _people()
    eng = _engagement(people)
    finding_id = _finding(people, eng).id
    task = Task.objects.create(
        engagement=eng, title="Validate", assigned_agent="validation-agent"
    )
    AgentMessage.objects.create(
        engagement=eng,
        task=task,
        message_type=AgentMessage.MessageType.VALIDATION_RESULT,
        payload={"finding_id": str(finding_id), "result": "CONFIRMED", "rationale": "yes"},
        finding_id=finding_id,
        sender_name="validation-agent",
    )
    AgentMessage.objects.create(
        engagement=eng,
        task=task,
        message_type=AgentMessage.MessageType.VALIDATION_RESULT,
        payload={"finding_id": str(finding_id), "result": "FALSE_POSITIVE", "rationale": "no"},
        finding_id=finding_id,
        sender_name="reviewer-agent",
    )
    result = conflict_services.detect_conflicts(engagement=eng)
    assert result["detected"] >= 1
    conflict = Conflict.objects.filter(
        engagement=eng, kind=Conflict.Kind.VALIDATION_CONFLICT
    ).first()
    assert conflict is not None
    assert conflict.status == Conflict.Status.ACKNOWLEDGED
    assert conflict.escalation_approval_id is not None
    assert Event.objects.filter(engagement=eng, event_type="conflict.escalated").exists()


def test_detect_challenge_conflict():
    people = _people()
    eng = _engagement(people)
    finding = Finding.objects.create(
        engagement=eng,
        title="Confirmed finding",
        description="Candidate.",
        severity="HIGH",
        confidence="HIGH",
        status="CONFIRMED",
        reported_by=people["lead"],
        reported_by_name="reviewer-agent",
    )
    AgentMessage.objects.create(
        engagement=eng,
        message_type=AgentMessage.MessageType.CHALLENGE,
        payload={"finding_id": str(finding.id), "rationale": "Not reproducible."},
        finding_id=finding.id,
        sender_name="reviewer-agent",
    )
    result = conflict_services.detect_conflicts(engagement=eng)
    assert result["detected"] >= 1
    conflict = Conflict.objects.filter(
        engagement=eng, kind=Conflict.Kind.CHALLENGE_CONFLICT
    ).first()
    assert conflict is not None
    assert conflict.status == Conflict.Status.ACKNOWLEDGED


def test_resolve_conflict_resumes_or_dismisses_branch():
    people = _people()
    eng = _engagement(people)
    finding_id = _finding(people, eng).id
    task = Task.objects.create(
        engagement=eng, title="Validate", assigned_agent="validation-agent"
    )
    AgentMessage.objects.create(
        engagement=eng,
        task=task,
        message_type=AgentMessage.MessageType.VALIDATION_RESULT,
        payload={"finding_id": str(finding_id), "result": "CONFIRMED"},
        finding_id=finding_id,
        sender_name="validation-agent",
    )
    AgentMessage.objects.create(
        engagement=eng,
        task=task,
        message_type=AgentMessage.MessageType.VALIDATION_RESULT,
        payload={"finding_id": str(finding_id), "result": "FALSE_POSITIVE"},
        finding_id=finding_id,
        sender_name="reviewer-agent",
    )
    conflict_services.detect_conflicts(engagement=eng)
    conflict = Conflict.objects.get(engagement=eng)
    resolved = conflict_services.resolve_conflict(
        conflict=conflict,
        actor=people["lead"],
        resolution="Tool evidence supports CONFIRMED; challenge dismissed.",
        status="DISMISSED",
        rationale="Reviewed evidence.",
    )
    assert resolved.status == Conflict.Status.DISMISSED
    assert resolved.resolved_by_id == people["lead"].id
    assert Event.objects.filter(engagement=eng, event_type="conflict.resolved").exists()


def test_resolve_conflict_requires_authorization():
    people = _people()
    eng = _engagement(people)
    finding_id = _finding(people, eng).id
    AgentMessage.objects.create(
        engagement=eng,
        message_type=AgentMessage.MessageType.VALIDATION_RESULT,
        payload={"finding_id": str(finding_id), "result": "CONFIRMED"},
        finding_id=finding_id,
        sender_name="validation-agent",
    )
    AgentMessage.objects.create(
        engagement=eng,
        message_type=AgentMessage.MessageType.VALIDATION_RESULT,
        payload={"finding_id": str(finding_id), "result": "FALSE_POSITIVE"},
        finding_id=finding_id,
        sender_name="reviewer-agent",
    )
    conflict_services.detect_conflicts(engagement=eng)
    conflict = Conflict.objects.get(engagement=eng)
    with pytest.raises(PermissionDenied):
        conflict_services.resolve_conflict(
            conflict=conflict,
            actor=people["outsider"],
            resolution="Outsider resolution.",
            status="RESOLVED",
        )


# ---------------------------------------------------------------- API


def test_api_create_message_human_sender():
    people = _people()
    eng = _engagement(people)
    task = Task.objects.create(engagement=eng, title="Msg task")
    client = _client_for(people["lead"])
    created = client.post(
        f"/api/engagements/{eng.slug}/messages/",
        {
            "message_type": "QUESTION",
            "payload": {"question": "Is http://192.168.178.39:3000 authorized?"},
            "recipient_type": "ROLE",
            "recipient_role": "reviewer",
        },
        format="json",
    )
    assert created.status_code == 201, created.content
    assert created.data["sender"] == "lead-r"
    assert created.data["recipient_role"] == "reviewer"

    outsider = _client_for(people["outsider"])
    assert outsider.post(
        f"/api/engagements/{eng.slug}/messages/",
        {"message_type": "QUESTION", "payload": {"question": "x"}},
        format="json",
    ).status_code == 404


def test_api_message_routes_and_orchestration():
    people = _people()
    eng = _engagement(people)
    msg = AgentMessage.objects.create(
        engagement=eng,
        message_type=AgentMessage.MessageType.TASK_ASSIGNMENT,
        payload={"task_id": "t-1", "summary": "Assign"},
        sender_name="system",
        recipient_type=AgentMessage.RecipientType.ROLE,
        recipient_role="validation",
    )
    routing.route_message(message=msg)
    client = _client_for(people["lead"])
    routes = client.get(f"/api/engagements/{eng.slug}/message-routes/")
    assert routes.status_code == 200
    assert routes.data["count"] >= 1

    decisions = client.get(f"/api/engagements/{eng.slug}/orchestration-decisions/")
    assert decisions.status_code == 200
    assert any(
        row["action"] == "MESSAGE_ROUTED" for row in decisions.data["results"]
    )


def test_api_create_plan_and_conflict_list():
    people = _people()
    eng = _engagement(people)
    client = _client_for(people["lead"])
    created = client.post(
        f"/api/engagements/{eng.slug}/plans/",
        {
            "objective": "API plan test.",
            "steps": [
                {"key": "s1", "title": "Step one", "assigned_agent": "recon-agent"},
            ],
        },
        format="json",
    )
    assert created.status_code == 201, created.content
    plan_id = created.data["id"]
    assert len(created.data["steps"]) == 1

    detail = client.get(f"/api/engagements/{eng.slug}/plans/{plan_id}/")
    assert detail.status_code == 200
    assert detail.data["steps"][0]["task_id"] is not None

    conflicts = client.get(f"/api/engagements/{eng.slug}/conflicts/")
    assert conflicts.status_code == 200


def test_api_plan_and_conflict_not_accessible_to_outsider():
    people = _people()
    eng = _engagement(people)
    outsider = _client_for(people["outsider"])
    assert outsider.get(f"/api/engagements/{eng.slug}/plans/").status_code == 404
    assert outsider.get(f"/api/engagements/{eng.slug}/conflicts/").status_code == 404


def test_sync_plans_updates_step_status_from_tasks():
    people = _people()
    eng = _engagement(people)
    plan, _ = planner.create_plan(
        engagement=eng,
        actor=people["lead"],
        objective="Sync plan.",
        steps=[{"key": "s1", "title": "Step", "assigned_agent": "recon-agent"}],
    )
    step = plan.steps.first()
    task = step.task
    task.status = Task.Status.COMPLETED
    task.save(update_fields=["status"])
    result = planner.sync_plans(engagement=eng)
    step.refresh_from_db()
    assert step.status == "COMPLETED"
    assert result["plans_completed"] >= 1
