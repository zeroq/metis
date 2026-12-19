import json
from io import StringIO

import pytest
from apps.accounts.permissions import accessible_engagements
from apps.engagements import services as engagement_services
from apps.engagements.models import Engagement, EngagementAuditEvent, EngagementMembership
from apps.events.models import Event
from apps.events.sanitize import sanitize_data
from apps.events.services import dispatch_pending_events, group_name_for_engagement, record_event
from django.contrib.auth import get_user_model
from django.core.management import call_command
from django.utils import timezone
from rest_framework.test import APIClient

User = get_user_model()

pytestmark = pytest.mark.django_db


class FakeChannelLayer:
    def __init__(self, fail_times: int = 0):
        self.sent = []
        self.fail_times = fail_times

    async def group_send(self, group, message):
        if self.fail_times > 0:
            self.fail_times -= 1
            raise RuntimeError("channel layer unavailable")
        self.sent.append((group, message))


@pytest.fixture
def people():
    return {
        "lead": User.objects.create_user(username="lead", password="pw"),
        "operator": User.objects.create_user(username="operator", password="pw"),
        "observer": User.objects.create_user(username="observer", password="pw"),
        "outsider": User.objects.create_user(username="outsider", password="pw"),
        "staff": User.objects.create_user(username="staff", password="pw", is_staff=True),
    }


@pytest.fixture
def engagement(people):
    eng = Engagement.objects.create(
        slug="event-eng",
        name="Event Engagement",
        status=Engagement.Status.ACTIVE,
        created_by=people["lead"],
    )
    EngagementMembership.objects.create(engagement=eng, user=people["operator"], role="OPERATOR")
    EngagementMembership.objects.create(engagement=eng, user=people["observer"], role="OBSERVER")
    return eng


def test_engagement_state_changes_persist_events_and_share_correlation(people, metis_repos):
    eng = engagement_services.create_engagement(
        actor=people["lead"],
        data={
            "slug": "outbox-eng",
            "name": "Outbox Engagement",
            "status": Engagement.Status.ACTIVE,
        },
    )
    created = Event.objects.get(engagement=eng, event_type="engagement.created")
    assert created.schema_version == 1
    assert created.actor == people["lead"]
    assert created.payload["slug"] == "outbox-eng"
    assert created.correlation_id
    assert created.dispatched_at is None

    audit = EngagementAuditEvent.objects.get(
        engagement=eng,
        action=EngagementAuditEvent.Action.ENGAGEMENT_CREATED,
    )
    assert audit.correlation_id == created.correlation_id

    engagement_services.add_scope_rule(
        engagement=eng,
        actor=people["operator"],
        data={"rule_type": "ALLOW", "target_kind": "DOMAIN", "pattern": "app.example.local"},
    )
    added = Event.objects.get(engagement=eng, event_type="scope_rule.added")
    assert added.payload["pattern"] == "app.example.local"
    assert added.correlation_id == EngagementAuditEvent.objects.get(
        engagement=eng, action=EngagementAuditEvent.Action.SCOPE_RULE_ADDED
    ).correlation_id

    engagement_services.update_engagement(
        engagement=eng,
        actor=people["lead"],
        changes={"status": Engagement.Status.PAUSED, "name": "Paused Outbox Engagement"},
    )
    engagement_services.archive_engagement(engagement=eng, actor=people["lead"])
    assert Event.objects.filter(engagement=eng, event_type="engagement.updated").exists()
    assert Event.objects.filter(engagement=eng, event_type="engagement.status_changed").exists()
    assert Event.objects.filter(engagement=eng, event_type="engagement.archived").exists()


def test_event_payloads_and_audit_details_are_redacted(people, engagement):
    clean = sanitize_data(
        {
            "password": "hunter2",
            "nested": {
                "api_token": "tok-123",
                "Authorization": "Bearer abc.def",
                "safe": "visible",
            },
            "items": ["token=secret-value"],
            "message": "authorization: Basic dXNlcjpwYXNz",
        }
    )
    assert clean["password"] == "[REDACTED]"
    assert clean["nested"]["api_token"] == "[REDACTED]"
    assert clean["nested"]["Authorization"] == "[REDACTED]"
    assert clean["nested"]["safe"] == "visible"
    assert "secret-value" not in clean["items"][0]
    assert "dXNlcjpwYXNz" not in clean["message"]

    event = record_event(
        engagement=engagement,
        event_type="observation.created",
        actor=people["lead"],
        payload={
            "summary": "Captured response with password=secret-value",
            "headers": {"cookie": "session=abc", "server": "nginx"},
        },
    )
    assert event.payload["headers"]["cookie"] == "[REDACTED]"
    assert event.payload["headers"]["server"] == "nginx"
    assert "secret-value" not in event.payload["summary"]

    audit = EngagementAuditEvent.objects.create(
        engagement=engagement,
        actor=people["lead"],
        action=EngagementAuditEvent.Action.ENGAGEMENT_UPDATED,
        target_type="engagement",
        target_id=str(engagement.id),
        summary="Updated",
        details={"token": "abc"},
    )
    from apps.engagements.audit import record_audit_event

    sanitized = record_audit_event(
        engagement=engagement,
        actor=people["lead"],
        action=EngagementAuditEvent.Action.ENGAGEMENT_UPDATED,
        target_type="engagement",
        target_id=str(engagement.id),
        summary="Updated with token=abc",
        details={"nested": {"api_key": "key-value"}, "ok": True},
        rationale="Used password=secret-value",
    )
    assert audit.pk
    assert sanitized.details["nested"]["api_key"] == "[REDACTED]"
    assert sanitized.details["ok"] is True
    assert "abc" not in sanitized.summary
    assert "secret-value" not in sanitized.rationale


def test_event_api_is_engagement_scoped_and_supports_after_cursor_recovery(
    people, engagement
):
    first = record_event(
        engagement=engagement,
        event_type="engagement.created",
        actor=people["lead"],
        payload={"summary": "first"},
    )
    second = record_event(
        engagement=engagement,
        event_type="task.created",
        actor=people["operator"],
        payload={"summary": "second"},
    )
    third = record_event(
        engagement=engagement,
        event_type="evidence.captured",
        actor=people["operator"],
        payload={"summary": "third"},
    )

    client = APIClient()
    client.force_authenticate(user=people["observer"])
    newest = client.get("/api/engagements/event-eng/events/")
    assert newest.status_code == 200
    ids = [row["id"] for row in newest.data["results"]]
    assert ids[:3] == [str(third.id), str(second.id), str(first.id)]
    assert newest.data["results"][0]["correlation_id"] == third.correlation_id

    after = client.get(f"/api/engagements/event-eng/events/?after={first.id}")
    assert after.status_code == 200
    assert [row["id"] for row in after.data["results"]] == [
        str(second.id),
        str(third.id),
    ]

    invalid = client.get("/api/engagements/event-eng/events/?after=not-a-uuid")
    assert invalid.status_code == 400

    client.force_authenticate(user=people["outsider"])
    assert client.get("/api/engagements/event-eng/events/").status_code == 404
    assert (
        client.get(f"/api/engagements/event-eng/events/?after={first.id}").status_code
        == 404
    )

    anonymous = APIClient()
    assert anonymous.get("/api/engagements/event-eng/events/").status_code in (401, 403)


def test_outbox_dispatcher_publishes_and_marks_dispatched(people, engagement):
    event = record_event(
        engagement=engagement,
        event_type="task.created",
        actor=people["lead"],
        payload={"summary": "dispatch me", "opaque": "not-in-db"},
    )
    fake = FakeChannelLayer()
    result = dispatch_pending_events(channel_layer=fake)
    assert result == {"attempted": 1, "dispatched": 1, "failed": 0, "error": ""}
    assert len(fake.sent) == 1
    group, message = fake.sent[0]
    assert group == group_name_for_engagement(engagement.id)
    assert message["type"] == "collaboration.event"
    assert message["event"]["id"] == str(event.id)
    assert message["event"]["event_type"] == "task.created"
    event.refresh_from_db()
    assert event.dispatched_at is not None
    assert event.dispatch_attempts == 1
    assert event.last_dispatch_error == ""

    assert dispatch_pending_events(channel_layer=fake) == {
        "attempted": 0,
        "dispatched": 0,
        "failed": 0,
        "error": "",
    }


def test_outbox_dispatcher_retries_failures(people, engagement):
    event = record_event(
        engagement=engagement,
        event_type="scope_rule.added",
        actor=people["lead"],
        payload={"summary": "retry me"},
    )
    failing = FakeChannelLayer(fail_times=1)
    result = dispatch_pending_events(channel_layer=failing)
    assert result == {"attempted": 1, "dispatched": 0, "failed": 1, "error": ""}
    event.refresh_from_db()
    assert event.dispatched_at is None
    assert event.dispatch_attempts == 1
    assert "channel layer unavailable" in event.last_dispatch_error

    retry = dispatch_pending_events(channel_layer=failing)
    assert retry == {"attempted": 1, "dispatched": 1, "failed": 0, "error": ""}
    event.refresh_from_db()
    assert event.dispatched_at is not None
    assert event.dispatch_attempts == 2
    assert event.last_dispatch_error == ""


def test_dispatch_events_management_command_runs(people, engagement):
    event = record_event(
        engagement=engagement,
        event_type="task.created",
        actor=people["lead"],
        payload={"summary": "command dispatch"},
    )
    out = StringIO()
    call_command("dispatch_events", "--once", stdout=out)
    payload = json.loads(out.getvalue())
    assert payload["attempted"] == 1
    assert payload["dispatched"] == 1
    event.refresh_from_db()
    assert event.dispatched_at is not None


@pytest.mark.django_db(transaction=True)
def test_websocket_authorization_and_event_delivery(people, engagement):
    from apps.events.consumers import EngagementConsumer
    from asgiref.sync import async_to_sync
    from asgiref.testing import ApplicationCommunicator
    from channels.layers import get_channel_layer

    async def run_unauthorized(user, slug, expected_code):
        communicator = ApplicationCommunicator(
            EngagementConsumer.as_asgi(),
            {
                "type": "websocket",
                "path": f"/ws/engagements/{slug}/",
                "headers": [],
                "query_string": b"",
                "url_route": {"kwargs": {"slug": slug}},
                "user": user,
                "channel_layer": get_channel_layer(),
            },
        )
        await communicator.send_input({"type": "websocket.connect"})
        output = await communicator.receive_output(timeout=2)
        await communicator.wait(timeout=2)
        assert output["type"] == "websocket.close"
        assert output["code"] == expected_code

    from django.contrib.auth.models import AnonymousUser

    async_to_sync(run_unauthorized)(AnonymousUser(), "event-eng", 4401)
    async_to_sync(run_unauthorized)(people["outsider"], "event-eng", 4404)
    async_to_sync(run_unauthorized)(people["lead"], "missing-eng", 4404)

    live_event = record_event(
        engagement=engagement,
        event_type="task.created",
        actor=people["lead"],
        payload={"summary": "live update"},
    )

    async def run_authorized():
        communicator = ApplicationCommunicator(
            EngagementConsumer.as_asgi(),
            {
                "type": "websocket",
                "path": "/ws/engagements/event-eng/",
                "headers": [],
                "query_string": b"",
                "url_route": {"kwargs": {"slug": "event-eng"}},
                "user": people["observer"],
                "channel_layer": get_channel_layer(),
            },
        )
        await communicator.send_input({"type": "websocket.connect"})
        accepted = await communicator.receive_output(timeout=2)
        assert accepted["type"] == "websocket.accept"

        async def receive_json():
            message = await communicator.receive_output(timeout=2)
            assert message["type"] == "websocket.send"
            return json.loads(message["text"])

        ready = await receive_json()
        assert ready == {"type": "connection.ready", "engagement": "event-eng"}

        await communicator.send_input(
            {"type": "websocket.receive", "text": json.dumps({"type": "ping"})}
        )
        assert await receive_json() == {"type": "pong"}

        layer = get_channel_layer()
        await layer.group_send(
            group_name_for_engagement(engagement.id),
            {"type": "collaboration.event", "event": {
                "id": str(live_event.id),
                "event_type": live_event.event_type,
                "schema_version": 1,
                "actor": "lead",
                "payload": live_event.payload,
                "correlation_id": live_event.correlation_id or None,
                "task_id": None,
                "finding_id": None,
                "agent_run_id": None,
                "created_at": timezone.now().isoformat(),
            }},
        )
        delivered = await receive_json()
        assert delivered["type"] == "event"
        assert delivered["event"]["id"] == str(live_event.id)

        await communicator.send_input({"type": "websocket.disconnect", "code": 1000})
        await communicator.wait(timeout=2)

    async_to_sync(run_authorized)()


def test_accessible_engagements_still_hides_event_data_from_outsiders(people, engagement):
    assert accessible_engagements(people["outsider"]).filter(pk=engagement.pk).exists() is False


def test_evidence_capture_persists_event_and_audit_with_derivation_rationale(
    people, engagement, metis_repos
):
    from apps.evidence.models import EvidenceArtifact
    from apps.evidence.services import create_evidence_artifact
    from apps.evidence.storage import LocalEvidenceStorage

    storage = LocalEvidenceStorage(base_dir=metis_repos["evidence"])
    original = create_evidence_artifact(
        engagement=engagement,
        text="status=200",
        media_type="text/plain; charset=utf-8",
        artifact_type=EvidenceArtifact.ArtifactType.HTTP_RESPONSE,
        captured_by=people["operator"],
        storage=storage,
    )
    captured = Event.objects.get(engagement=engagement, event_type="evidence.captured")
    assert captured.payload["evidence_id"] == str(original.id)
    assert captured.payload["sha256"] == original.sha256
    audit = EngagementAuditEvent.objects.get(
        engagement=engagement,
        action=EngagementAuditEvent.Action.EVIDENCE_CAPTURED,
        target_id=str(original.id),
    )
    assert audit.correlation_id == captured.correlation_id
    assert audit.actor == people["operator"]

    derived = create_evidence_artifact(
        engagement=engagement,
        text="status=200 redacted",
        media_type="text/plain; charset=utf-8",
        derived_from=original,
        derivation_reason="Remove sensitive response headers.",
        captured_by=people["operator"],
        storage=storage,
    )
    derived_event = Event.objects.get(engagement=engagement, event_type="evidence.derived")
    assert derived_event.payload["derived_from"] == str(original.id)
    derived_audit = EngagementAuditEvent.objects.get(
        engagement=engagement,
        action=EngagementAuditEvent.Action.EVIDENCE_DERIVED,
        target_id=str(derived.id),
    )
    assert derived_audit.rationale == "Remove sensitive response headers."


@pytest.mark.django_db(transaction=True)
def test_websocket_session_authentication_through_asgi_stack(people, engagement):
    from asgiref.sync import async_to_sync
    from asgiref.testing import ApplicationCommunicator
    from channels.layers import get_channel_layer
    from config.asgi import application
    from django.conf import settings
    from django.test import Client

    http_client = Client()
    http_client.force_login(people["observer"])
    session_cookie = http_client.cookies[settings.SESSION_COOKIE_NAME].value

    async def connect_with_cookie(cookie_value):
        scope = {
            "type": "websocket",
            "path": "/ws/engagements/event-eng/",
            "raw_path": b"/ws/engagements/event-eng/",
            "headers": [
                (b"origin", b"http://localhost"),
                (
                    b"cookie",
                    f"{settings.SESSION_COOKIE_NAME}={cookie_value}".encode(),
                ),
            ],
            "query_string": b"",
            "scheme": "ws",
            "server": ("localhost", 8000),
            "client": ("127.0.0.1", 12345),
            "subprotocols": [],
            "channel_layer": get_channel_layer(),
        }
        communicator = ApplicationCommunicator(application, scope)
        await communicator.send_input({"type": "websocket.connect"})
        output = await communicator.receive_output(timeout=3)
        return communicator, output

    async def run():
        communicator, output = await connect_with_cookie(session_cookie)
        assert output["type"] == "websocket.accept"
        ready_msg = await communicator.receive_output(timeout=2)
        assert ready_msg["type"] == "websocket.send"
        assert json.loads(ready_msg["text"]) == {
            "type": "connection.ready",
            "engagement": "event-eng",
        }
        await communicator.send_input({"type": "websocket.disconnect", "code": 1000})
        await communicator.wait(timeout=2)

        denied, denied_output = await connect_with_cookie("invalid-session")
        assert denied_output["type"] == "websocket.close"
        assert denied_output["code"] == 4401
        await denied.wait(timeout=2)

    async_to_sync(run)()
