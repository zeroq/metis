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


def test_activation_enqueues_scope_derived_recon_tasks_idempotently(
    people, metis_repos
):
    from apps.engagements import services as engagement_services

    lead = people["lead"]
    eng = Engagement.objects.create(
        slug="kickoff-eng",
        name="Kickoff Engagement",
        status=Engagement.Status.DRAFT,
        allowed_tools=["httpx"],
        created_by=lead,
    )
    allow_one = ScopeRule.objects.create(
        engagement=eng,
        rule_type=ScopeRule.RuleType.ALLOW,
        target_kind=ScopeRule.TargetKind.URL_PREFIX,
        pattern="http://192.0.2.20:3000",
        added_by=lead,
    )
    allow_two = ScopeRule.objects.create(
        engagement=eng,
        rule_type=ScopeRule.RuleType.ALLOW,
        target_kind=ScopeRule.TargetKind.DOMAIN,
        pattern="app.example.local",
        added_by=lead,
    )
    ScopeRule.objects.create(
        engagement=eng,
        rule_type=ScopeRule.RuleType.EXCLUDE,
        target_kind=ScopeRule.TargetKind.DOMAIN,
        pattern="excluded.example.local",
        added_by=lead,
    )

    # Draft activations do not enqueue work; only the ACTIVE transition kicks off.
    assert autonomy.kickoff_engagement(engagement=eng, actor=lead) == []
    engagement_services.update_engagement(
        engagement=eng, actor=lead, changes={"status": Engagement.Status.ACTIVE}
    )
    eng.refresh_from_db()
    assert eng.status == Engagement.Status.ACTIVE

    tasks = list(
        Task.objects.filter(
            engagement=eng, assigned_agent="recon-agent"
        ).order_by("title")
    )
    assert len(tasks) == 2
    assert all(task.status == Task.Status.QUEUED for task in tasks)
    assert all(task.created_by_id == lead.id for task in tasks)
    assert all(task.metadata["source"] == "engagement_scope_kickoff" for task in tasks)
    scoped = {task.metadata["scope_rule_id"]: task for task in tasks}
    assert set(scoped) == {str(allow_one.id), str(allow_two.id)}
    assert scoped[str(allow_one.id)].scope == "http://192.0.2.20:3000"
    assert "http://192.0.2.20:3000" in scoped[str(allow_one.id)].title
    assert scoped[str(allow_two.id)].scope == "app.example.local"
    assert all("EXCLUDE" in task.description for task in tasks)
    assert OrchestrationDecision.objects.filter(
        engagement=eng,
        action=OrchestrationDecision.Action.KICKOFF_ENQUEUED,
    ).count() == 2
    assert Event.objects.filter(
        engagement=eng, event_type="task.kickoff_enqueued"
    ).count() == 2

    # Re-activation and direct retries cannot duplicate kickoff work.
    engagement_services.update_engagement(
        engagement=eng, actor=lead, changes={"status": Engagement.Status.PAUSED}
    )
    engagement_services.update_engagement(
        engagement=eng, actor=lead, changes={"status": Engagement.Status.ACTIVE}
    )
    assert autonomy.kickoff_engagement(engagement=eng, actor=lead)
    assert Task.objects.filter(engagement=eng, assigned_agent="recon-agent").count() == 2
    assert OrchestrationDecision.objects.filter(
        engagement=eng,
        action=OrchestrationDecision.Action.KICKOFF_ENQUEUED,
    ).count() == 2
    assert Event.objects.filter(
        engagement=eng, event_type="task.kickoff_enqueued"
    ).count() == 2


def test_activation_without_allow_scope_does_not_enqueue_recon(people, metis_repos):
    from apps.engagements import services as engagement_services

    lead = people["lead"]
    eng = Engagement.objects.create(
        slug="empty-scope-eng",
        name="Empty Scope Engagement",
        status=Engagement.Status.DRAFT,
        created_by=lead,
    )
    ScopeRule.objects.create(
        engagement=eng,
        rule_type=ScopeRule.RuleType.EXCLUDE,
        target_kind=ScopeRule.TargetKind.DOMAIN,
        pattern="excluded.example.local",
        added_by=lead,
    )
    engagement_services.update_engagement(
        engagement=eng, actor=lead, changes={"status": Engagement.Status.ACTIVE}
    )
    assert not Task.objects.filter(engagement=eng).exists()


def test_active_scope_changes_enqueue_new_scope_version_with_dedupe(
    people, metis_repos
):
    from apps.engagements import services as engagement_services

    lead = people["lead"]
    eng = Engagement.objects.create(
        slug="active-scope-eng",
        name="Active Scope Engagement",
        status=Engagement.Status.ACTIVE,
        allowed_tools=["httpx"],
        created_by=lead,
    )
    assert not Task.objects.filter(engagement=eng).exists()

    rule = engagement_services.add_scope_rule(
        engagement=eng,
        actor=lead,
        data={
            "rule_type": "ALLOW",
            "target_kind": "DOMAIN",
            "pattern": "one.example.local",
        },
    )
    tasks = list(Task.objects.filter(engagement=eng, assigned_agent="recon-agent"))
    assert len(tasks) == 1
    assert tasks[0].scope == "one.example.local"

    # Non-scope metadata updates do not re-enqueue duplicate recon work.
    engagement_services.update_scope_rule(
        rule=rule, actor=lead, changes={"notes": "Primary app"}
    )
    assert Task.objects.filter(engagement=eng, assigned_agent="recon-agent").count() == 1

    # A scope pattern change creates new recon work for the new scope version.
    engagement_services.update_scope_rule(
        rule=rule, actor=lead, changes={"pattern": "two.example.local"}
    )
    tasks = list(
        Task.objects.filter(
            engagement=eng, assigned_agent="recon-agent"
        ).order_by("created_at")
    )
    assert len(tasks) == 2
    assert {task.scope for task in tasks} == {
        "one.example.local",
        "two.example.local",
    }
    assert OrchestrationDecision.objects.filter(
        engagement=eng,
        action=OrchestrationDecision.Action.KICKOFF_ENQUEUED,
    ).count() == 2

    # Exclude-only changes never enqueue recon tasks.
    engagement_services.add_scope_rule(
        engagement=eng,
        actor=lead,
        data={
            "rule_type": "EXCLUDE",
            "target_kind": "DOMAIN",
            "pattern": "skip.example.local",
        },
    )
    assert Task.objects.filter(engagement=eng, assigned_agent="recon-agent").count() == 2


def test_orchestration_decisions_api_exposes_rationale_and_filters(people, engagement):
    from apps.engagements.models import EngagementMembership
    from apps.events.models import Event
    from rest_framework.test import APIClient

    lead = people["lead"]
    EngagementMembership.objects.create(
        engagement=engagement, user=lead, role="LEAD"
    )
    task = Task.objects.create(
        engagement=engagement, title="Recon", assigned_agent="recon-agent"
    )
    event = Event.objects.create(
        engagement=engagement,
        event_type="observation.created",
        task_id=task.id,
        payload={
            "kind": "observation",
            "summary": "Found host",
            "agent_id": "recon-agent",
            "task_id": str(task.id),
            "observation": {"url": "http://192.0.2.10:3000/", "status_code": 200},
        },
    )
    autonomy.process_observation_events(engagement=engagement)
    decision = OrchestrationDecision.objects.get(
        engagement=engagement,
        action=OrchestrationDecision.Action.FOLLOW_UP_TASK_CREATED,
    )

    client = APIClient()
    client.force_authenticate(user=lead)
    response = client.get(
        f"/api/engagements/{engagement.slug}/orchestration-decisions/"
    )
    assert response.status_code == 200
    assert response.data["count"] >= 1
    assert any(
        row["id"] == str(decision.id)
        and row["rationale"]
        and row["details"]["source_event_id"] == str(event.id)
        for row in response.data["results"]
    )
    filtered = client.get(
        f"/api/engagements/{engagement.slug}/orchestration-decisions/"
        "?action=FOLLOW_UP_TASK_CREATED"
    )
    assert filtered.status_code == 200
    assert filtered.data["count"] >= 1
    assert all(
        row["action"] == "FOLLOW_UP_TASK_CREATED" for row in filtered.data["results"]
    )
    detail = client.get(
        f"/api/engagements/{engagement.slug}/orchestration-decisions/{decision.id}/"
    )
    assert detail.status_code == 200
    assert detail.data["task_id"] == str(decision.task_id)


def test_claim_enforces_per_agent_concurrency_budget(people, engagement):
    from apps.agents import services as agent_services

    other = Engagement.objects.create(
        slug="agent-budget-eng",
        name="Agent Budget",
        status=Engagement.Status.ACTIVE,
        created_by=people["lead"],
    )
    third = Engagement.objects.create(
        slug="agent-budget-other",
        name="Agent Budget Other",
        status=Engagement.Status.ACTIVE,
        created_by=people["lead"],
    )
    Task.objects.create(
        engagement=engagement, title="Recon one", assigned_agent="recon-agent"
    )
    Task.objects.create(
        engagement=other, title="Recon two", assigned_agent="recon-agent"
    )
    Task.objects.create(
        engagement=third, title="Web test", assigned_agent="web-testing-agent"
    )

    first = agent_services.claim_next_task(
        worker_id="budget-worker", max_per_engagement=1, max_per_agent=1
    )
    assert first is not None
    assert first[0].assigned_agent == "recon-agent"
    second = agent_services.claim_next_task(
        worker_id="budget-worker", max_per_engagement=1, max_per_agent=1
    )
    assert second is not None
    assert second[0].assigned_agent == "web-testing-agent"
    blocked = agent_services.claim_next_task(
        worker_id="budget-worker", max_per_engagement=1, max_per_agent=1
    )
    assert blocked is None
