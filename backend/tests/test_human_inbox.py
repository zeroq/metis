"""Human-in-the-loop structured message inbox and replies (#27)."""

import pytest
from apps.accounts.permissions import EngagementRole
from apps.agents.models import AgentMessage, MessageInboxState
from apps.agents.services import record_agent_message
from apps.approvals.models import ApprovalRequest
from apps.engagements.models import Engagement, EngagementMembership
from apps.findings.models import Finding
from apps.tasks.models import Task
from django.contrib.auth import get_user_model
from django.utils import timezone
from rest_framework.test import APIClient

User = get_user_model()
pytestmark = pytest.mark.django_db


@pytest.fixture
def people():
    return {
        "lead": User.objects.create_user(username="inbox-lead", password="pw"),
        "operator": User.objects.create_user(username="inbox-op", password="pw"),
        "observer": User.objects.create_user(username="inbox-obs", password="pw"),
        "outsider": User.objects.create_user(username="inbox-out", password="pw"),
    }


@pytest.fixture
def engagement(people):
    eng = Engagement.objects.create(
        slug="inbox-eng",
        name="Inbox Engagement",
        status=Engagement.Status.ACTIVE,
        created_by=people["lead"],
    )
    EngagementMembership.objects.create(
        engagement=eng, user=people["operator"], role=EngagementRole.OPERATOR
    )
    EngagementMembership.objects.create(
        engagement=eng, user=people["observer"], role=EngagementRole.OBSERVER
    )
    return eng


def _client(user):
    client = APIClient()
    client.force_authenticate(user=user)
    return client


def _question(engagement, *, task=None, finding_id=None):
    return record_agent_message(
        engagement=engagement,
        message_type=AgentMessage.MessageType.QUESTION,
        payload={"question": "Should we test the admin API with the current account?"},
        sender_type=AgentMessage.SenderType.AGENT,
        sender_name="recon-agent",
        recipient_type=AgentMessage.RecipientType.HUMAN,
        recipient="lead",
        task=task,
        finding_id=finding_id,
    )


def test_inbox_lists_actionable_messages_with_links_and_unread_state(
    people, engagement
):
    task = Task.objects.create(
        engagement=engagement, title="Recon task", assigned_agent="recon-agent"
    )
    finding = Finding.objects.create(
        engagement=engagement,
        title="Candidate finding",
        severity=Finding.Severity.MEDIUM,
        confidence=Finding.Confidence.MEDIUM,
        reported_by=people["lead"],
    )
    question = _question(engagement, task=task, finding_id=finding.id)
    record_agent_message(
        engagement=engagement,
        message_type=AgentMessage.MessageType.OBSERVATION,
        payload={"summary": "Observed something"},
        sender_type=AgentMessage.SenderType.AGENT,
        sender_name="recon-agent",
    )
    record_agent_message(
        engagement=engagement,
        message_type=AgentMessage.MessageType.QUESTION,
        payload={"question": "Human-authored question"},
        sender_type=AgentMessage.SenderType.HUMAN,
        sender_actor=people["lead"],
        sender_name="lead",
    )

    client = _client(people["lead"])
    response = client.get("/api/engagements/inbox-eng/messages/inbox/")
    assert response.status_code == 200
    assert response.data["unread_count"] == 1
    results = response.data["results"]
    assert [item["id"] for item in results] == [str(question.id)]
    item = results[0]
    assert item["message_type"] == "QUESTION"
    assert item["is_read"] is False
    assert item["can_reply"] is True
    assert item["task"] == {
        "id": str(task.id),
        "title": "Recon task",
        "status": task.status,
    }
    assert item["finding"]["id"] == str(finding.id)
    assert item["finding"]["title"] == "Candidate finding"

    # Filtering by unread keeps the message; read filter hides it.
    unread = client.get(
        "/api/engagements/inbox-eng/messages/inbox/", {"status": "unread"}
    )
    assert [m["id"] for m in unread.data["results"]] == [str(question.id)]
    read = client.get(
        "/api/engagements/inbox-eng/messages/inbox/", {"status": "read"}
    )
    assert read.data["results"] == []

    # Per-user read state.
    read_response = client.post(
        f"/api/engagements/inbox-eng/messages/{question.id}/read/"
    )
    assert read_response.status_code == 200
    assert read_response.data["is_read"] is True
    detail = client.get(f"/api/engagements/inbox-eng/messages/{question.id}/")
    assert detail.data["is_read"] is True
    assert detail.data["read_at"] is not None
    assert (
        client.get("/api/engagements/inbox-eng/messages/inbox/").data["unread_count"]
        == 0
    )

    # Another user still sees the message unread.
    other = _client(people["operator"])
    other_detail = other.get(f"/api/engagements/inbox-eng/messages/{question.id}/")
    assert other_detail.data["is_read"] is False
    assert (
        other.get("/api/engagements/inbox-eng/messages/inbox/").data["unread_count"]
        == 1
    )

    unread_response = client.post(
        f"/api/engagements/inbox-eng/messages/{question.id}/unread/"
    )
    assert unread_response.status_code == 200
    assert unread_response.data["is_read"] is False
    assert MessageInboxState.objects.filter(message=question, user=people["lead"]).exists()


def test_structured_human_reply_validates_threads_and_deduplicates(people, engagement):
    task = Task.objects.create(
        engagement=engagement, title="Discovery task", assigned_agent="web-agent"
    )
    question = _question(engagement, task=task)
    client = _client(people["lead"])

    # Invalid decision payload fails schema validation (missing rationale).
    bad = client.post(
        f"/api/engagements/inbox-eng/messages/{question.id}/reply/",
        {"payload": {"decision": "proceed"}},
        format="json",
    )
    assert bad.status_code == 400

    payload = {
        "payload": {
            "decision": "proceed_with_authentication_testing",
            "rationale": "Within approved scope.",
        },
        "idempotency_key": "reply-1",
    }
    first = client.post(
        f"/api/engagements/inbox-eng/messages/{question.id}/reply/",
        payload,
        format="json",
    )
    assert first.status_code == 201, first.data
    reply = first.data
    assert reply["message_type"] == "DECISION"
    assert reply["sender_type"] == "HUMAN"
    assert reply["parent_message_id"] == str(question.id)
    assert reply["thread_id"] == str(question.id)
    assert reply["task"]["id"] == str(task.id)
    assert reply["payload"]["decision"] == "proceed_with_authentication_testing"

    # Idempotent retry does not create a second reply.
    second = client.post(
        f"/api/engagements/inbox-eng/messages/{question.id}/reply/",
        payload,
        format="json",
    )
    assert second.status_code == 201
    assert second.data["id"] == reply["id"]
    assert AgentMessage.objects.filter(parent_message=question).count() == 1

    # Thread endpoint returns root + replies in order.
    thread = client.get(
        f"/api/engagements/inbox-eng/messages/{question.id}/thread/"
    )
    assert thread.status_code == 200
    assert [item["id"] for item in thread.data["messages"]] == [
        str(question.id),
        reply["id"],
    ]

    # Root message detail exposes reply count and replying marks it read.
    detail = client.get(f"/api/engagements/inbox-eng/messages/{question.id}/")
    assert detail.data["reply_count"] == 1
    assert detail.data["is_read"] is True

    # Non-actionable messages cannot be replied to from the inbox.
    observation = record_agent_message(
        engagement=engagement,
        message_type=AgentMessage.MessageType.OBSERVATION,
        payload={"summary": "Observation only"},
        sender_type=AgentMessage.SenderType.AGENT,
        sender_name="recon-agent",
    )
    not_allowed = client.post(
        f"/api/engagements/inbox-eng/messages/{observation.id}/reply/",
        {
            "payload": {
                "decision": "ack",
                "rationale": "Not actionable",
            }
        },
        format="json",
    )
    assert not_allowed.status_code == 400


def test_reply_to_approval_request_records_decision(people, engagement):
    task = Task.objects.create(
        engagement=engagement, title="Approval task", assigned_agent="recon-agent"
    )
    approval = ApprovalRequest.objects.create(
        engagement=engagement,
        action_type=ApprovalRequest.ActionType.HUMAN_ATTENTION,
        action={"kind": "human_attention"},
        action_fingerprint="f" * 64,
        rationale="Agent needs a decision.",
        task=task,
        expires_at=timezone.now() + timezone.timedelta(hours=1),
    )
    message = record_agent_message(
        engagement=engagement,
        message_type=AgentMessage.MessageType.APPROVAL_REQUEST,
        payload={
            "action": "human_attention",
            "rationale": "Agent needs a decision.",
            "approval_id": str(approval.id),
        },
        sender_type=AgentMessage.SenderType.AGENT,
        sender_name="recon-agent",
        recipient_type=AgentMessage.RecipientType.HUMAN,
        recipient="lead",
        task=task,
    )
    client = _client(people["lead"])
    response = client.post(
        f"/api/engagements/inbox-eng/messages/{message.id}/reply/",
        {
            "payload": {
                "approval_id": str(approval.id),
                "decision": "APPROVED",
                "rationale": "Approved within scope.",
            }
        },
        format="json",
    )
    assert response.status_code == 201, response.data
    approval.refresh_from_db()
    assert approval.status == ApprovalRequest.Status.APPROVED
    assert response.data["message_type"] == "APPROVAL_RESULT"
    assert response.data["payload"]["decision"] == "APPROVED"
    assert response.data["parent_message_id"] == str(message.id)


def test_outsider_cannot_access_inbox(people, engagement):
    _question(engagement)
    client = _client(people["outsider"])
    assert client.get("/api/engagements/inbox-eng/messages/inbox/").status_code == 404
    assert client.get("/api/engagements/inbox-eng/messages/").status_code == 404
