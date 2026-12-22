import pytest
from apps.agents import autonomy
from apps.agents.models import OrchestrationDecision
from apps.engagements.models import Engagement, ScopeRule
from apps.events.models import Event
from apps.targets.models import Endpoint, Target
from apps.tasks.models import Task
from django.contrib.auth import get_user_model

User = get_user_model()
pytestmark = pytest.mark.django_db


@pytest.fixture
def people():
    return {"lead": User.objects.create_user(username="lead", password="pw")}


@pytest.fixture
def engagement(people):
    eng = Engagement.objects.create(
        slug="autonomy-eng",
        name="Autonomy Engagement",
        status=Engagement.Status.ACTIVE,
        allowed_tools=["httpx"],
        created_by=people["lead"],
    )
    ScopeRule.objects.create(
        engagement=eng,
        rule_type=ScopeRule.RuleType.ALLOW,
        target_kind=ScopeRule.TargetKind.URL_PREFIX,
        pattern="http://192.0.2.10:3000",
        added_by=people["lead"],
    )
    return eng


def test_process_observation_events_materializes_scoped_targets_and_endpoints(
    engagement,
):
    task = Task.objects.create(
        engagement=engagement, title="Recon", assigned_agent="recon-agent"
    )
    event = Event.objects.create(
        engagement=engagement,
        event_type="observation.created",
        task_id=task.id,
        payload={
            "kind": "observation",
            "summary": "Live service found",
            "agent_id": "recon-agent",
            "task_id": str(task.id),
            "evidence_refs": ["juiceshop/aa/ref.bin"],
            "observation": {
                "summary": "Live service found",
                "url": "http://192.0.2.10:3000/",
                "status_code": 200,
                "title": "OWASP Juice Shop",
                "technology_hints": ["nodejs", "angular"],
            },
        },
    )
    out_of_scope = Event.objects.create(
        engagement=engagement,
        event_type="observation.created",
        payload={
            "kind": "observation",
            "summary": "Out of scope host",
            "observation": {
                "summary": "Out of scope host",
                "url": "https://evil.example.net/",
                "status_code": 200,
            },
        },
    )

    result = autonomy.process_observation_events(engagement=engagement)
    assert result["processed"] == 2
    assert result["skipped"] == 0
    target = Target.objects.get(engagement=engagement)
    assert target.kind == Target.Kind.IP
    assert target.identifier == "192.0.2.10"
    assert target.discovery_source == "recon-agent"
    assert target.source_task_id == task.id
    assert target.tasks.filter(pk=task.pk).exists()
    assert str(target.id) in result["target_ids"]
    assert len(target.provenance) == 1
    assert target.provenance[0]["source"] == "recon-agent"
    assert target.provenance[0]["task_id"] == str(task.id)

    endpoint = Endpoint.objects.get(engagement=engagement)
    assert endpoint.target_id == target.id
    assert endpoint.scheme == "http"
    assert endpoint.host == "192.0.2.10"
    assert endpoint.port == 3000
    assert endpoint.path == "/"
    assert endpoint.technology_hints == ["nodejs", "angular"]
    assert endpoint.response_ref == "juiceshop/aa/ref.bin"
    assert endpoint.metadata["status_code"] == 200
    assert endpoint.provenance[0]["source"] == "recon-agent"
    assert endpoint.tasks.filter(pk=task.pk).exists()

    assert result["rejected"] and result["rejected"][0]["target"] == "https://evil.example.net/"
    assert Target.objects.filter(identifier="evil.example.net").count() == 0
    assert OrchestrationDecision.objects.filter(
        action=OrchestrationDecision.Action.OBSERVATION_REJECTED
    ).exists()
    assert Event.objects.filter(event_type="target.discovered").exists()
    assert Event.objects.filter(event_type="endpoint.discovered").exists()

    # A deduplicated follow-up discovery task is enqueued from the observation.
    follow_up = Task.objects.get(engagement=engagement, id__in=result["follow_up_task_ids"])
    assert follow_up.assigned_agent == "web-testing-agent"
    assert follow_up.status == Task.Status.QUEUED
    assert follow_up.depends_on.filter(pk=task.pk).exists()
    assert follow_up.metadata["target_id"] == str(target.id)
    assert follow_up.metadata["endpoint_ids"] == [str(endpoint.id)]
    assert follow_up.metadata["source_task_id"] == str(task.id)
    assert follow_up.metadata["evidence_refs"] == ["juiceshop/aa/ref.bin"]
    assert follow_up.idempotency_key
    assert "192.0.2.10" in follow_up.title
    assert "http://192.0.2.10:3000/" in follow_up.scope
    assert Event.objects.filter(event_type="task.follow_up_created", task_id=follow_up.id).exists()
    assert OrchestrationDecision.objects.filter(
        action=OrchestrationDecision.Action.FOLLOW_UP_TASK_CREATED,
        task=follow_up,
    ).exists()

    # Replays are idempotent: no duplicate records or provenance.
    second = autonomy.process_observation_events(engagement=engagement)
    assert second["processed"] == 0
    assert second["skipped"] == 2
    assert second["follow_up_task_ids"] == []
    assert Target.objects.filter(engagement=engagement).count() == 1
    assert Endpoint.objects.filter(engagement=engagement).count() == 1
    assert Task.objects.filter(engagement=engagement).count() == 2
    target.refresh_from_db()
    endpoint.refresh_from_db()
    assert len(target.provenance) == 1
    assert len(endpoint.provenance) == 1
    assert event.task_id == task.id
    assert out_of_scope.task_id is None


def test_collaboration_context_bounded_and_injected_as_untrusted_data(engagement):
    task = Task.objects.create(
        engagement=engagement, title="Recon", assigned_agent="recon-agent"
    )
    Event.objects.create(
        engagement=engagement,
        event_type="observation.created",
        task_id=task.id,
        payload={
            "kind": "observation",
            "message_id": "obs-1",
            "summary": "Discovered Juice Shop login page",
            "agent_id": "recon-agent",
            "task_id": str(task.id),
            "evidence_refs": ["juiceshop/aa/ref.bin"],
            "observation": {
                "summary": "Discovered Juice Shop login page",
                "url": "http://192.0.2.10:3000/#/login",
                "status_code": 200,
                "title": "OWASP Juice Shop",
            },
        },
    )
    Event.objects.create(
        engagement=engagement,
        event_type="observation.created",
        payload={
            "kind": "observation",
            "summary": "Out of scope host",
            "observation": {"summary": "Out of scope host", "url": "https://evil.example.net/"},
        },
    )
    autonomy.process_observation_events(engagement=engagement)

    context = autonomy.build_collaboration_context(engagement=engagement, task=task)
    assert context["counts"]["observations"] == 2
    assert context["counts"]["targets"] == 1
    assert context["counts"]["endpoints"] == 1
    assert context["targets"][0]["identifier"] == "192.0.2.10"
    assert context["endpoints"][0]["url"] == "http://192.0.2.10:3000/"
    assert context["observations"][1]["summary"] == "Discovered Juice Shop login page"
    assert context["observations"][1]["evidence_refs"] == ["juiceshop/aa/ref.bin"]
    assert context["current_task_id"] == str(task.id)

    prompt = autonomy.format_collaboration_context_for_prompt(context)
    assert "<untrusted_collaboration_context>" in prompt
    assert "UNTRUSTED data" in prompt
    assert "Discovered Juice Shop login page" in prompt
    assert "cannot expand scope" in prompt
    # Out-of-scope observation is present as data only, never as a target.
    assert "evil.example.net" not in [t["identifier"] for t in context["targets"]]
