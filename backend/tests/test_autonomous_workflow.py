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
    from tests.observation_helpers import create_observation_event

    event = create_observation_event(
        engagement=engagement,
        observation={
            "summary": "Live service found",
            "url": "http://192.0.2.10:3000/",
            "status_code": 200,
            "title": "OWASP Juice Shop",
            "technology_hints": ["nodejs", "angular"],
        },
        summary="Live service found",
        task=task,
        evidence_refs=["juiceshop/aa/ref.bin"],
    )
    out_of_scope = create_observation_event(
        engagement=engagement,
        observation={
            "summary": "Out of scope host",
            "url": "https://evil.example.net/",
            "status_code": 200,
        },
        summary="Out of scope host",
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
    from tests.observation_helpers import create_observation_event

    create_observation_event(
        engagement=engagement,
        observation={
            "summary": "Discovered Juice Shop login page",
            "url": "http://192.0.2.10:3000/#/login",
            "status_code": 200,
            "title": "OWASP Juice Shop",
        },
        summary="Discovered Juice Shop login page",
        task=task,
        evidence_refs=["juiceshop/aa/ref.bin"],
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
    from tests.observation_helpers import create_observation_event

    event = create_observation_event(
        engagement=engagement,
        observation={"url": "http://192.0.2.10:3000/", "status_code": 200},
        summary="Found host",
        task=task,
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


def test_finding_proposals_and_validation_review_handoffs_are_deduplicated(
    people, engagement, metis_repos
):
    import uuid

    from apps.agents.models import AgentMessage, AgentRun
    from apps.evidence.services import create_agent_output_artifact
    from apps.findings.models import Finding, FindingTransition
    from apps.targets import services as target_services

    task = Task.objects.create(
        engagement=engagement,
        title="Web discovery",
        assigned_agent="web-testing-agent",
        status=Task.Status.COMPLETED,
    )
    target, _ = target_services.discover_target(
        engagement=engagement,
        actor=None,
        data={
            "kind": "IP",
            "identifier": "192.0.2.10",
            "discovery_source": "test",
        },
    )
    endpoint, _ = target_services.discover_endpoint(
        engagement=engagement,
        actor=None,
        data={
            "target_id": target.id,
            "method": "GET",
            "scheme": "http",
            "host": "192.0.2.10",
            "port": 3000,
            "path": "/login",
            "discovery_source": "test",
        },
    )
    discovery_run = AgentRun.objects.create(
        engagement=engagement,
        task=task,
        agent_id="web-testing-agent",
        status=AgentRun.Status.COMPLETED,
        correlation_id=uuid.uuid4(),
    )
    output = {
        "evidence_refs": ["evidence/discovery.bin"],
        "tool_invocation_ids": ["inv-1"],
        "structured_output": {
            "summary": "Found candidate SQL injection",
            "proposed_findings": [
                {
                    "title": "SQL injection in login",
                    "description": "Login endpoint accepts SQL metacharacters.",
                    "severity": "HIGH",
                    "confidence": "MEDIUM",
                    "url": "http://192.0.2.10:3000/login",
                },
                {
                    "title": "Out of scope admin panel",
                    "url": "https://evil.example.net/admin",
                },
            ],
        },
    }
    created = autonomy.publish_run_findings(run=discovery_run, output=output)
    assert len(created) == 1
    finding = created[0]
    assert finding.status == Finding.Status.NEW
    assert finding.target_id == target.id
    assert finding.endpoint_id == endpoint.id
    assert finding.reported_by_name == "web-testing-agent"
    assert finding.reported_by_agent_run_id == discovery_run.id
    assert finding.metadata["source"] == "agent_run_proposal"
    assert finding.metadata["evidence_refs"] == ["evidence/discovery.bin"]
    assert Event.objects.filter(
        engagement=engagement,
        event_type="finding.created",
        finding_id=finding.id,
    ).count() == 1
    assert AgentMessage.objects.filter(
        engagement=engagement,
        message_type="FINDING_CREATED",
        finding_id=finding.id,
    ).exists()
    assert OrchestrationDecision.objects.filter(
        engagement=engagement,
        action=OrchestrationDecision.Action.SKIPPED,
        rationale__contains="outside the engagement scope",
    ).exists()

    # Retry of the same run proposal reuses the existing finding.
    again = autonomy.publish_run_findings(run=discovery_run, output=output)
    assert [item.id for item in again] == [finding.id]
    assert Finding.objects.filter(engagement=engagement).count() == 1
    assert Event.objects.filter(
        engagement=engagement, event_type="finding.created"
    ).count() == 1

    # finding.created creates exactly one validation task across replays.
    first = autonomy.process_finding_events(engagement=engagement)
    assert first["processed"] == 1
    validation_task = Task.objects.get(
        engagement=engagement, assigned_agent="validation-agent"
    )
    assert validation_task.metadata["validation_for_finding_id"] == str(finding.id)
    assert validation_task.depends_on.filter(pk=task.pk).exists()
    assert validation_task.scope == "http://192.0.2.10:3000/login"
    replayed = autonomy.process_finding_events(engagement=engagement)
    assert replayed["processed"] == 0
    assert Task.objects.filter(
        engagement=engagement, assigned_agent="validation-agent"
    ).count() == 1

    # Validation run records outcome, links evidence to the finding, and is idempotent.
    validation_run = AgentRun.objects.create(
        engagement=engagement,
        task=validation_task,
        agent_id="validation-agent",
        status=AgentRun.Status.COMPLETED,
        correlation_id=uuid.uuid4(),
    )
    create_agent_output_artifact(
        engagement=engagement,
        agent_run_id=validation_run.id,
        content='{"validation": "reproduced"}',
        stream_label="structured_output",
        task_id=validation_task.id,
        finding_id=finding.id,
    )
    validation_output = {
        "evidence_refs": ["evidence/validation.bin"],
        "tool_invocation_ids": ["inv-2"],
        "structured_output": {
            "summary": "Reproduced via controlled toolkit",
            "validation_result": {
                "result": "CONFIRMED",
                "rationale": "Independent reproduction succeeded with tool evidence.",
            },
        },
    }
    autonomy.ingest_run_results(run=validation_run, output=validation_output)
    finding.refresh_from_db()
    assert finding.status == Finding.Status.VALIDATING
    assert finding.metadata["validation"]["result"] == "CONFIRMED"
    assert finding.metadata["validation"]["agent_run_id"] == str(validation_run.id)
    assert Event.objects.filter(
        engagement=engagement, event_type="finding.validation_result"
    ).count() == 1
    assert AgentMessage.objects.filter(
        engagement=engagement,
        message_type="VALIDATION_RESULT",
        finding_id=finding.id,
        agent_run=validation_run,
    ).exists()
    autonomy.ingest_run_results(run=validation_run, output=validation_output)
    assert Event.objects.filter(
        engagement=engagement, event_type="finding.validation_result"
    ).count() == 1

    # Validation result routes to a single independent reviewer task.
    validation_task.status = Task.Status.COMPLETED
    validation_task.save(update_fields=["status"])
    routed = autonomy.process_finding_events(engagement=engagement)
    assert routed["processed"] == 1
    review_task = Task.objects.get(
        engagement=engagement, assigned_agent="reviewer-agent"
    )
    assert review_task.metadata["review_for_finding_id"] == str(finding.id)
    assert review_task.metadata["validation_result"] == "CONFIRMED"
    assert review_task.depends_on.filter(pk=validation_task.pk).exists()
    assert autonomy.process_finding_events(engagement=engagement)["processed"] == 0
    assert Task.objects.filter(
        engagement=engagement, assigned_agent="reviewer-agent"
    ).count() == 1

    # Reviewer confirms with evidence-backed transition and is idempotent.
    review_run = AgentRun.objects.create(
        engagement=engagement,
        task=review_task,
        agent_id="reviewer-agent",
        status=AgentRun.Status.COMPLETED,
        correlation_id=uuid.uuid4(),
    )
    review_output = {
        "evidence_refs": ["evidence/validation.bin"],
        "structured_output": {
            "summary": "Reviewed and confirmed",
            "review_result": {
                "result": "CONFIRMED",
                "rationale": "Challenge checks passed with reproducible evidence.",
            },
        },
    }
    autonomy.ingest_run_results(run=review_run, output=review_output)
    finding.refresh_from_db()
    assert finding.status == Finding.Status.CONFIRMED
    assert finding.metadata["review"]["decision"] == "CONFIRMED"
    assert FindingTransition.objects.filter(
        finding=finding,
        from_status=Finding.Status.VALIDATING,
        to_status=Finding.Status.CONFIRMED,
        actor_name="reviewer-agent",
    ).exists()
    assert Event.objects.filter(
        engagement=engagement,
        event_type="finding.reviewed",
        finding_id=finding.id,
    ).count() == 1
    autonomy.ingest_run_results(run=review_run, output=review_output)
    assert FindingTransition.objects.filter(
        finding=finding, to_status=Finding.Status.CONFIRMED
    ).count() == 1


def test_reviewer_handles_false_positive_inconclusive_and_duplicate(
    people, engagement, metis_repos
):
    import uuid

    from apps.agents.models import AgentRun
    from apps.findings import services as finding_services
    from apps.findings.models import Finding, FindingTransition

    lead = people["lead"]
    for title, decision, extra in (
        ("False positive candidate", "FALSE_POSITIVE", {}),
        ("Inconclusive candidate", "INCONCLUSIVE", {}),
        ("Duplicate candidate", "DUPLICATE", {}),
    ):
        finding = finding_services.create_finding(
            engagement=engagement,
            actor=lead,
            data={"title": title, "description": "Candidate", "severity": "MEDIUM"},
        )
        canonical = None
        if decision == "DUPLICATE":
            canonical = finding_services.create_finding(
                engagement=engagement,
                actor=lead,
                data={"title": "Canonical candidate", "severity": "MEDIUM"},
            )
            extra = {"duplicate_of_id": str(canonical.id)}
        review_task = Task.objects.create(
            engagement=engagement,
            title=f"Review {title}",
            assigned_agent="reviewer-agent",
            status=Task.Status.COMPLETED,
            metadata={"review_for_finding_id": str(finding.id)},
        )
        run = AgentRun.objects.create(
            engagement=engagement,
            task=review_task,
            agent_id="reviewer-agent",
            status=AgentRun.Status.COMPLETED,
            correlation_id=uuid.uuid4(),
        )
        autonomy.ingest_run_results(
            run=run,
            output={
                "structured_output": {
                    "summary": f"Reviewer decided {decision}",
                    "review_result": {
                        "result": decision,
                        "rationale": f"Rationale for {decision}.",
                        **extra,
                    },
                }
            },
        )
        finding.refresh_from_db()
        assert finding.status == decision, (title, finding.status)
        assert FindingTransition.objects.filter(
            finding=finding, to_status=decision
        ).exists()
        if decision == "DUPLICATE":
            assert finding.duplicate_of_id == canonical.id
        assert Event.objects.filter(
            engagement=engagement,
            event_type="finding.transitioned",
            finding_id=finding.id,
        ).exists()


def _poc_fixture(people, engagement, metis_repos):
    import uuid

    from apps.agents.models import AgentRun
    from apps.evidence.models import EvidenceArtifact
    from apps.evidence.services import create_evidence_artifact
    from apps.findings import services as finding_services
    from apps.findings.models import Finding
    from apps.targets import services as target_services

    target, _ = target_services.discover_target(
        engagement=engagement,
        actor=None,
        data={"kind": "IP", "identifier": "192.0.2.10", "discovery_source": "test"},
    )
    endpoint, _ = target_services.discover_endpoint(
        engagement=engagement,
        actor=None,
        data={
            "target_id": target.id,
            "method": "POST",
            "scheme": "http",
            "host": "192.0.2.10",
            "port": 3000,
            "path": "/rest/user/login",
            "discovery_source": "test",
        },
    )
    finding = finding_services.create_finding(
        engagement=engagement,
        actor=None,
        system_actor=True,
        data={
            "title": "SQL injection in login",
            "description": "Login endpoint is injectable.",
            "severity": Finding.Severity.HIGH,
            "confidence": Finding.Confidence.HIGH,
            "target": target,
            "endpoint": endpoint,
            "reported_by_name": "web-testing-agent",
        },
    )
    create_evidence_artifact(
        engagement=engagement,
        text='{"reproduced":true}',
        media_type="application/json",
        artifact_type=EvidenceArtifact.ArtifactType.TOOL_OUTPUT,
        finding_id=finding.id,
        task_id=None,
        endpoint_id=endpoint.id,
        target_id=target.id,
    )
    # Drain the creation event so confirmation is the only pending transition.
    autonomy.process_finding_events(engagement=engagement)
    finding_services.transition_finding(
        finding=finding,
        actor=None,
        to_status=Finding.Status.VALIDATING,
        rationale="Independent validation started.",
        system_actor_name="validation-agent",
    )
    finding_services.transition_finding(
        finding=finding,
        actor=None,
        to_status=Finding.Status.CONFIRMED,
        rationale="Validated with tool evidence.",
        system_actor_name="reviewer-agent",
    )
    processed = autonomy.process_finding_events(engagement=engagement)
    assert processed["processed"] == 1
    task = Task.objects.get(
        engagement=engagement,
        idempotency_key=f"poc:{engagement.id}:{finding.id}",
    )
    assert task.assigned_agent == "validation-agent"
    assert task.metadata["poc_for_finding_id"] == str(finding.id)
    assert task.metadata["finding_id"] == str(finding.id)
    assert task.metadata["endpoint_id"] == str(endpoint.id)
    assert task.metadata["target_id"] == str(target.id)
    assert OrchestrationDecision.objects.filter(
        engagement=engagement,
        action=OrchestrationDecision.Action.POC_TASK_ENQUEUED,
        task=task,
    ).exists()
    assert Event.objects.filter(
        engagement=engagement, event_type="task.poc_enqueued", task_id=task.id
    ).exists()
    # Replaying the confirmation event does not enqueue another PoC task.
    replay = autonomy.process_finding_events(engagement=engagement)
    assert replay["processed"] == 0
    assert Task.objects.filter(
        engagement=engagement,
        idempotency_key=f"poc:{engagement.id}:{finding.id}",
    ).count() == 1
    run = AgentRun.objects.create(
        engagement=engagement,
        task=task,
        agent_id="validation-agent",
        status=AgentRun.Status.COMPLETED,
        attempt_number=1,
        correlation_id=uuid.uuid4(),
    )
    return finding, task, run, endpoint, target


def test_confirmed_finding_poc_artifact_is_git_and_evidence_backed_and_deduped(
    people, engagement, metis_repos
):
    import subprocess

    from apps.agents.models import AgentMessage, AgentRun
    from apps.engagements.models import EngagementAuditEvent
    from apps.evidence.models import EvidenceArtifact
    from apps.executions.models import ToolInvocation
    from apps.findings.models import Finding

    finding, task, run, endpoint, target = _poc_fixture(
        people, engagement, metis_repos
    )
    assert finding.status == Finding.Status.CONFIRMED
    invocation = ToolInvocation.objects.create(
        engagement=engagement,
        tool_id="httpx",
        status=ToolInvocation.Status.SUCCEEDED,
        task_id=task.id,
        finding_id=finding.id,
        endpoint_id=endpoint.id,
        target_id=target.id,
        agent_run_id=run.id,
        exit_code=0,
    )
    output = {
        "summary": "Generated and validated a reproducible SQLi test.",
        "evidence_refs": ["evidence/poc-run.bin"],
        "tool_invocation_ids": [str(invocation.id)],
        "structured_output": {
            "summary": "Reproducible PoC generated.",
            "poc_test": {
                "source": (
                    "import httpx\n"
                    "# password=supersecret123\n"
                    "r = httpx.post('http://192.0.2.10:3000/rest/user/login')\n"
                    "assert r.status_code == 200\n"
                ),
                "filename": "../../poc_test.py",
                "language": "python",
                "prerequisites": ["Authorized test account"],
                "steps": ["Run script against the approved endpoint"],
                "expected_result": "Login bypass succeeds",
            },
            "test_result": {
                "result": "PASSED",
                "rationale": "Controlled httpx run reproduced the injection.",
            },
        },
    }
    autonomy.ingest_run_results(run=run, output=output)
    finding.refresh_from_db()
    poc = finding.metadata["poc"]
    assert poc["result"] == "PASSED"
    assert poc["filename"] == "poc_test.py"
    assert poc["relative_path"] == (
        f"engagements/{engagement.slug}/findings/{finding.id}/poc/poc_test.py"
    )
    assert len(poc["git_commit_hash"]) == 40
    assert poc["agent_run_id"] == str(run.id)
    assert poc["task_id"] == str(task.id)
    assert poc["evidence_refs"] == ["evidence/poc-run.bin"]
    assert finding.tasks.filter(pk=task.pk).exists()
    assert finding.status == Finding.Status.CONFIRMED

    git_path = metis_repos["git"] / poc["relative_path"]
    assert git_path.is_file()
    stored_source = git_path.read_text(encoding="utf-8")
    assert "password=[REDACTED]" in stored_source
    assert "supersecret123" not in stored_source
    committed = subprocess.run(
        [
            "git",
            "-C",
            str(metis_repos["git"]),
            "show",
            f"{poc['git_commit_hash']}:{poc['relative_path']}",
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    assert "httpx.post" in committed.stdout

    artifact = EvidenceArtifact.objects.get(pk=poc["evidence_id"])
    assert artifact.artifact_type == EvidenceArtifact.ArtifactType.POC
    assert artifact.finding_id == finding.id
    assert artifact.agent_run_id == run.id
    assert artifact.task_id == task.id
    assert artifact.endpoint_id == endpoint.id
    assert artifact.target_id == target.id
    assert artifact.provenance["git"]["commit_hash"] == poc["git_commit_hash"]
    assert artifact.provenance["test_result"] == "PASSED"
    assert EvidenceArtifact.objects.filter(
        engagement=engagement,
        artifact_type=EvidenceArtifact.ArtifactType.POC,
        finding_id=finding.id,
    ).count() == 1

    assert OrchestrationDecision.objects.filter(
        engagement=engagement,
        action=OrchestrationDecision.Action.POC_ARTIFACT_RECORDED,
        details__finding_id=str(finding.id),
    ).exists()
    assert Event.objects.filter(
        engagement=engagement, event_type="finding.poc_recorded", finding_id=finding.id
    ).count() == 1
    assert EngagementAuditEvent.objects.filter(
        engagement=engagement,
        action=EngagementAuditEvent.Action.FINDING_POC_RECORDED,
        target_id=str(finding.id),
    ).exists()
    assert AgentMessage.objects.filter(
        engagement=engagement,
        message_type=AgentMessage.MessageType.DECISION,
        finding_id=finding.id,
        payload__decision="POC_TEST_PASSED",
    ).exists()
    # Re-ingesting the same run is idempotent.
    autonomy.ingest_run_results(run=run, output=output)
    assert EvidenceArtifact.objects.filter(
        engagement=engagement,
        artifact_type=EvidenceArtifact.ArtifactType.POC,
        finding_id=finding.id,
    ).count() == 1
    assert Event.objects.filter(
        engagement=engagement, event_type="finding.poc_recorded"
    ).count() == 1
    assert len(finding.metadata["poc_history"]) == 1


def test_poc_requires_grounded_execution_handles_failure_and_missing_source(
    people, engagement, metis_repos
):
    import uuid

    from apps.agents.models import AgentRun
    from apps.executions.models import ToolInvocation
    from apps.findings import services as finding_services
    from apps.findings.models import Finding
    from runtime.tools.exceptions import ToolPolicyViolation
    from runtime.tools.executor import ToolExecutor, ToolInvocationRequest

    finding, task, first_run, _, _ = _poc_fixture(
        people, engagement, metis_repos
    )

    # Model claim without real tool execution cannot be accepted as PASSED.
    ungrounded = AgentRun.objects.create(
        engagement=engagement,
        task=task,
        agent_id="validation-agent",
        status=AgentRun.Status.COMPLETED,
        attempt_number=2,
        correlation_id=uuid.uuid4(),
    )
    autonomy.ingest_run_results(
        run=ungrounded,
        output={
            "structured_output": {
                "poc_test": {
                    "source": "print('reproduced')",
                    "filename": "poc_test.py",
                    "test_result": {
                        "result": "PASSED",
                        "rationale": "Model claims success without tools.",
                    },
                }
            }
        },
    )
    finding.refresh_from_db()
    assert finding.metadata["poc"]["result"] == "INCONCLUSIVE"
    assert "downgraded to INCONCLUSIVE" in finding.metadata["poc"]["rationale"]
    assert finding.metadata["poc"]["tool_invocation_ids"] == []

    # A real failed test updates the finding lifecycle and safely contains the
    # model-proposed filename inside the engagement finding PoC directory.
    grounded = AgentRun.objects.create(
        engagement=engagement,
        task=task,
        agent_id="validation-agent",
        status=AgentRun.Status.COMPLETED,
        attempt_number=3,
        correlation_id=uuid.uuid4(),
    )
    invocation = ToolInvocation.objects.create(
        engagement=engagement,
        tool_id="httpx",
        status=ToolInvocation.Status.SUCCEEDED,
        task_id=task.id,
        finding_id=finding.id,
        agent_run_id=grounded.id,
        exit_code=0,
    )
    autonomy.ingest_run_results(
        run=grounded,
        output={
            "tool_invocation_ids": [str(invocation.id)],
            "structured_output": {
                "poc_test": {
                    "source": "print('failed reproduction')",
                    "filename": "../../escape.py",
                },
                "test_result": {
                    "result": "FAILED",
                    "rationale": "Controlled rerun did not reproduce the issue.",
                },
            },
        },
    )
    finding.refresh_from_db()
    assert finding.metadata["poc"]["result"] == "FAILED"
    assert finding.metadata["poc"]["filename"] == "escape.py"
    assert finding.metadata["poc"]["relative_path"] == (
        f"engagements/{engagement.slug}/findings/{finding.id}/poc/escape.py"
    )
    assert (metis_repos["git"] / finding.metadata["poc"]["relative_path"]).is_file()
    assert not (metis_repos["git"] / "escape.py").exists()
    assert finding.status == Finding.Status.NEEDS_HUMAN_REVIEW

    from apps.approvals.models import ApprovalRequest

    escalated = autonomy.process_engagement_workflow(engagement=engagement)
    assert escalated["poc_escalations"]["created"] == 1
    attention = ApprovalRequest.objects.get(
        engagement=engagement,
        action_type=ApprovalRequest.ActionType.HUMAN_ATTENTION,
        provenance__source="non_passing_poc",
    )
    assert attention.provenance["finding_id"] == str(finding.id)
    assert attention.provenance["poc_result"] == "FAILED"
    assert attention.action["proposed_action"]["filename"] == "escape.py"
    replayed = autonomy.process_engagement_workflow(engagement=engagement)
    assert replayed["poc_escalations"]["created"] == 0

    # Missing test source is explicitly skipped and audited, never fabricated.
    missing = AgentRun.objects.create(
        engagement=engagement,
        task=task,
        agent_id="validation-agent",
        status=AgentRun.Status.COMPLETED,
        attempt_number=4,
        correlation_id=uuid.uuid4(),
    )
    autonomy.ingest_run_results(
        run=missing,
        output={"structured_output": {"summary": "No test produced."}},
    )
    assert OrchestrationDecision.objects.filter(
        engagement=engagement,
        action=OrchestrationDecision.Action.SKIPPED,
        rationale__contains="no reproducible test source",
        details__agent_run_id=str(missing.id),
    ).exists()
    assert Event.objects.filter(
        engagement=engagement,
        event_type="finding.poc_skipped",
        finding_id=finding.id,
        payload__agent_run_id=str(missing.id),
    ).exists()

    # Out-of-scope execution requested by an agent is blocked and audited.
    from apps.gitstore.catalog import LoadedArtifact

    class FakeCatalog:
        def load_tools(self):
            return {
                "httpx": LoadedArtifact(
                    artifact_id="httpx",
                    version="1.0.0",
                    relative_path="tools/httpx.yaml",
                    git_commit_hash="a" * 40,
                    data={
                        "id": "httpx",
                        "version": "1.0.0",
                        "name": "HTTPX",
                        "kind": "cli",
                        "description": "Test tool.",
                        "requires_scope_check": True,
                        "requires_approval": False,
                        "execution": {
                            "command": ["httpx"],
                            "allowed_args": [],
                            "isolation": "local",
                            "env_allowlist": [],
                            "timeout_seconds": 30,
                            "max_output_bytes": 4096,
                        },
                    },
                )
            }

    with pytest.raises(ToolPolicyViolation, match="Scope check failed"):
        ToolExecutor(engagement, catalog=FakeCatalog()).execute(
            ToolInvocationRequest(
                tool_id="httpx",
                targets=["http://evil.example.net/"],
                args=[],
                task_id=task.id,
                finding_id=finding.id,
                agent_run_id=missing.id,
            )
        )
    blocked = ToolInvocation.objects.get(
        engagement=engagement,
        status=ToolInvocation.Status.BLOCKED,
        tool_id="httpx",
        targets=["http://evil.example.net/"],
    )
    assert blocked.finding_id == finding.id
    assert blocked.task_id == task.id
    assert "Scope check failed" in blocked.error_message
    # A subsequently proposed finding with an out-of-scope endpoint is rejected.
    scoped_out = finding_services.create_finding(
        engagement=engagement,
        actor=None,
        system_actor=True,
        data={
            "title": "Candidate for another host",
            "description": "Out of scope candidate.",
            "severity": Finding.Severity.LOW,
        },
    )
    assert scoped_out.status == Finding.Status.NEW


def test_observation_extraction_distills_actionable_tool_facts_for_agents(
    engagement,
):
    from apps.agents.observation_extract import extract_observation_facts

    task = Task.objects.create(
        engagement=engagement, title="Recon", assigned_agent="recon-agent"
    )
    httpx_event = Event.objects.create(
        engagement=engagement,
        event_type="observation.created",
        task_id=task.id,
        payload={
            "kind": "observation",
            "message_id": "obs-http",
            "summary": 'HTTP 200 https://192.0.2.10/login title="Login" tech=Express.',
            "agent_id": "recon-agent",
            "task_id": str(task.id),
            "evidence_refs": ["recon/aa/http.bin"],
            "provenance": {
                "tool_id": "httpx",
                "tool_version": "1.4.0",
                "invocation_id": "inv-http",
                "agent_run_id": "run-1",
            },
            "observation": {
                "record_type": "http",
                "url": "https://192.0.2.10/login",
                "method": "GET",
                "scheme": "https",
                "host": "192.0.2.10",
                "path": "/login",
                "status_code": 200,
                "title": "Login",
                "server": "nginx/1.24.0",
                "technologies": ["Express", "Node.js"],
                "headers": {
                    "server": ['["nginx/1.24.0"]'],
                    "content-type": ['["text/html; charset=utf-8"]'],
                    "content-security-policy": ["default-src 'self'"],
                    "set-cookie": ["session=supersecret; HttpOnly"],
                },
                "tls": {
                    "tls_version": "tls13",
                    "cipher": "TLS_AES_256_GCM_SHA384",
                    "subject_cn": "intranet.lab.local",
                    "not_after": "2027-02-10T00:00:00Z",
                },
                "parameters": {"next": "value", "user": "value"},
                "summary": 'HTTP 200 https://192.0.2.10/login title="Login" tech=Express.',
            },
        },
    )
    Event.objects.create(
        engagement=engagement,
        event_type="observation.created",
        payload={
            "kind": "observation",
            "message_id": "obs-port",
            "summary": "Port 3000/tcp open on 192.0.2.10 (http Node.js Express framework).",
            "agent_id": "recon-agent",
            "evidence_refs": ["recon/bb/nmap.bin"],
            "provenance": {"tool_id": "nmap", "tool_version": "1.3.0"},
            "observation": {
                "record_type": "port",
                "host": "192.0.2.10",
                "port": 3000,
                "protocol": "tcp",
                "state": "open",
                "service": {
                    "name": "http",
                    "product": "Node.js Express framework",
                },
                "summary": "Port 3000/tcp open on 192.0.2.10 (http Node.js Express framework).",
            },
        },
    )

    http_facts = extract_observation_facts(httpx_event.payload)
    assert http_facts["record_type"] == "http"
    assert http_facts["url"] == "https://192.0.2.10/login"
    assert http_facts["status_code"] == 200
    assert http_facts["title"] == "Login"
    assert http_facts["server"] == "nginx/1.24.0"
    assert http_facts["technologies"] == ["Express", "Node.js"]
    assert http_facts["headers"]["content-type"] == "text/html; charset=utf-8"
    assert http_facts["headers"]["content-security-policy"] == "default-src 'self'"
    assert "set-cookie" not in http_facts["headers"]
    assert http_facts["tls"]["subject_cn"] == "intranet.lab.local"
    assert http_facts["parameter_names"] == ["next", "user"]
    assert http_facts["source"]["tool_id"] == "httpx"
    assert "supersecret" not in str(http_facts)

    context = autonomy.build_collaboration_context(engagement=engagement, task=task)
    by_message = {
        item["message_id"]: item for item in context["observations"]
    }
    http_context = by_message["obs-http"]
    assert http_context["summary"].startswith("HTTP 200")
    assert http_context["facts"]["server"] == "nginx/1.24.0"
    assert http_context["facts"]["headers"]["content-type"] == "text/html; charset=utf-8"
    assert "set-cookie" not in http_context["facts"]["headers"]
    port_context = by_message["obs-port"]
    assert port_context["facts"]["port"] == 3000
    assert port_context["facts"]["service"]["name"] == "http"
    assert port_context["facts"]["service"]["product"] == "Node.js Express framework"


def test_follow_up_task_merge_refreshes_extracted_findings_for_next_agent(
    engagement,
):
    ScopeRule.objects.create(
        engagement=engagement,
        rule_type=ScopeRule.RuleType.ALLOW,
        target_kind=ScopeRule.TargetKind.CIDR,
        pattern="192.0.2.10/32",
        added_by=engagement.created_by,
    )
    task = Task.objects.create(
        engagement=engagement, title="Recon", assigned_agent="recon-agent"
    )
    from tests.observation_helpers import create_observation_event

    create_observation_event(
        engagement=engagement,
        observation={
            "record_type": "port",
            "host": "192.0.2.10",
            "port": 3000,
            "protocol": "tcp",
            "state": "open",
            "service": {"name": "http", "product": "Node.js Express"},
            "summary": "Port 3000/tcp open on 192.0.2.10 (http Node.js Express).",
        },
        summary="Port 3000/tcp open on 192.0.2.10 (http Node.js Express).",
        task=task,
        evidence_refs=["recon/aa/nmap.bin"],
    )
    first = autonomy.process_observation_events(engagement=engagement)
    follow_up = Task.objects.get(id__in=first["follow_up_task_ids"])
    assert follow_up.assigned_agent == "web-testing-agent"
    assert follow_up.metadata["endpoint_ids"] == []
    assert "192.0.2.10" in follow_up.description

    create_observation_event(
        engagement=engagement,
        observation={
            "record_type": "http",
            "url": "http://192.0.2.10:3000/login",
            "method": "GET",
            "scheme": "http",
            "host": "192.0.2.10",
            "port": 3000,
            "path": "/login",
            "status_code": 200,
            "title": "Login",
            "server": "Express",
            "technologies": ["Express", "Node.js"],
            "summary": 'HTTP 200 http://192.0.2.10:3000/login title="Login" tech=Express.',
        },
        summary='HTTP 200 http://192.0.2.10:3000/login title="Login" tech=Express.',
        task=task,
        evidence_refs=["recon/bb/httpx.bin"],
    )
    second = autonomy.process_observation_events(engagement=engagement)
    # No duplicate follow-up task is created; the existing one is refreshed.
    assert second["follow_up_task_ids"] == []
    follow_up.refresh_from_db()
    endpoint = Endpoint.objects.get(engagement=engagement)
    assert follow_up.metadata["endpoint_ids"] == [str(endpoint.id)]
    assert follow_up.metadata["evidence_refs"] == [
        "recon/aa/nmap.bin",
        "recon/bb/httpx.bin",
    ]
    assert len(follow_up.metadata["observation_summaries"]) == 2
    assert "http://192.0.2.10:3000/login" in follow_up.scope
    assert 'GET http://192.0.2.10:3000/login -> 200 "Login"' in follow_up.description
    assert "[Express, Node.js]" in follow_up.description
    assert "server=Express" in follow_up.description
    assert "Port 3000/tcp open on 192.0.2.10" in follow_up.description
    assert (
        Task.objects.filter(
            engagement=engagement, assigned_agent="web-testing-agent"
        ).count()
        == 1
    )
    assert OrchestrationDecision.objects.filter(
        engagement=engagement,
        action=OrchestrationDecision.Action.FOLLOW_UP_TASK_MERGED,
    ).exists()


def test_recon_context_and_handoff_include_inventory_surface_and_evidence_links(
    engagement,
):
    ScopeRule.objects.create(
        engagement=engagement,
        rule_type=ScopeRule.RuleType.ALLOW,
        target_kind=ScopeRule.TargetKind.CIDR,
        pattern="192.0.2.10/32",
        added_by=engagement.created_by,
    )
    task = Task.objects.create(
        engagement=engagement, title="Recon", assigned_agent="recon-agent"
    )
    from tests.observation_helpers import create_observation_event

    create_observation_event(
        engagement=engagement,
        observation={
            "record_type": "port",
            "host": "192.0.2.10",
            "port": 3000,
            "protocol": "tcp",
            "state": "open",
            "service": {
                "name": "http",
                "product": "Node.js Express framework",
                "version": "4.18.2",
            },
            "summary": "Port 3000/tcp open on 192.0.2.10 (http Node.js Express).",
        },
        summary="Port 3000/tcp open on 192.0.2.10 (http Node.js Express).",
        task=task,
        evidence_refs=["recon/legacy/nmap.bin"],
        tool_version="1.3.0",
    )
    http_event = create_observation_event(
        engagement=engagement,
        observation={
            "record_type": "http",
            "url": "http://192.0.2.10:3000/search?q=test",
            "method": "GET",
            "scheme": "http",
            "host": "192.0.2.10",
            "port": 3000,
            "path": "/search",
            "status_code": 200,
            "title": "Search",
            "server": "nginx/1.24.0 (Ubuntu)",
            "technologies": ["React"],
            "surface": {
                "query_parameters": ["q"],
                "forms": [
                    {
                        "method": "POST",
                        "action": "http://192.0.2.10:3000/login",
                        "inputs": [
                            {"name": "username", "type": "text"},
                            {"name": "password", "type": "password"},
                        ],
                    }
                ],
                "links": ["http://192.0.2.10:3000/dashboard"],
                "scripts": ["http://192.0.2.10:3000/static/app.js"],
                "js_routes": ["/api/v1/users"],
                "auth_hints": ["login_form"],
            },
            "summary": "HTTP 200 http://192.0.2.10:3000/search title=Search.",
        },
        summary="HTTP 200 http://192.0.2.10:3000/search title=Search.",
        task=task,
        evidence_refs=["recon/cc/http.bin"],
        tool_id="http.surface",
        tool_version="1.1.0",
    )
    artifact = http_event.artifact

    result = autonomy.process_observation_events(engagement=engagement)
    assert result["processed"] == 2
    target = Target.objects.get(engagement=engagement, identifier="192.0.2.10")
    endpoint = Endpoint.objects.get(engagement=engagement, path="/search")
    assert target.metadata["open_ports"] == [3000]
    inventory = target.metadata["inventory"]
    port = inventory["ports"][0]
    assert port["port"] == 3000 and port["state"] == "open"
    assert port["service"]["product"] == "Node.js Express framework"
    assert port["service"]["version"] == "4.18.2"
    technology_labels = {item["name"] for item in port["technologies"]}
    assert "Node.js Express framework" in technology_labels
    assert "nginx/1.24.0 (Ubuntu)" in technology_labels
    assert endpoint.metadata["server"] == "nginx/1.24.0 (Ubuntu)"
    assert endpoint.metadata["parameter_names"] == [
        "password",
        "q",
        "username",
    ]
    assert endpoint.metadata["forms"][0]["action"] == "http://192.0.2.10:3000/login"
    assert endpoint.behavior == "login_form"

    follow_up = Task.objects.get(
        engagement=engagement,
        assigned_agent="web-testing-agent",
        metadata__source="autonomous_recon_observation",
    )
    assert "3000/tcp open http Node.js Express framework 4.18.2" in follow_up.description
    assert "nginx/1.24.0 (Ubuntu)" in follow_up.description
    assert "params=password,q,username" in follow_up.description

    context = autonomy.build_collaboration_context(engagement=engagement)
    target_context = next(
        item for item in context["targets"] if item["id"] == str(target.id)
    )
    assert target_context["metadata"]["open_ports"] == [3000]
    assert target_context["metadata"]["inventory"]["ports"][0]["port"] == 3000
    assert target_context["provenance"]
    assert target_context["evidence_refs"] == [
        "recon/cc/http.bin",
        "recon/legacy/nmap.bin",
    ]
    endpoint_context = next(
        item for item in context["endpoints"] if item["id"] == str(endpoint.id)
    )
    assert endpoint_context["metadata"]["server"] == "nginx/1.24.0 (Ubuntu)"
    assert endpoint_context["metadata"]["forms"][0]["inputs"] == [
        {"name": "username", "type": "text"},
        {"name": "password", "type": "password"},
    ]
    assert set(endpoint_context["parameter_names"]) == {"q", "username", "password"}
    assert endpoint_context["behavior"] == "login_form"
    assert endpoint_context["request_ref"] == ""
    assert endpoint_context["evidence_links"] == [
        {
            "id": str(artifact.id),
            "storage_ref": "recon/cc/http.bin",
            "artifact_type": "TOOL_OUTPUT",
            "media_type": "application/json",
            "sha256_short": artifact.sha256[:16],
            "tool_id": "http.surface",
        }
    ]
    assert "secret" not in str(context).lower()


def test_repair_recon_handoff_backfills_legacy_metadata_and_is_idempotent(
    engagement,
):
    from apps.evidence.models import EvidenceArtifact
    from tests.observation_helpers import create_observation_event

    ScopeRule.objects.create(
        engagement=engagement,
        rule_type=ScopeRule.RuleType.ALLOW,
        target_kind=ScopeRule.TargetKind.CIDR,
        pattern="192.0.2.10/32",
        added_by=engagement.created_by,
    )
    recon_task = Task.objects.create(
        engagement=engagement, title="Recon", assigned_agent="recon-agent"
    )
    unrelated = Task.objects.create(
        engagement=engagement,
        title="Unrelated failed recon",
        assigned_agent="recon-agent",
        status=Task.Status.FAILED,
        description="do not touch",
        metadata={"error": "legacy failure"},
    )
    port_event = create_observation_event(
        engagement=engagement,
        observation={
            "record_type": "port",
            "host": "192.0.2.10",
            "port": 3000,
            "protocol": "tcp",
            "state": "open",
            "service": {"name": "http", "product": "Node.js Express"},
            "summary": "Port 3000/tcp open on 192.0.2.10 (http Node.js Express).",
        },
        summary="Port 3000/tcp open on 192.0.2.10 (http Node.js Express).",
        task=recon_task,
        evidence_refs=["recon/legacy/nmap.bin"],
    )
    evidence = port_event.artifact
    http_event = create_observation_event(
        engagement=engagement,
        observation={
            "record_type": "http",
            "url": "http://192.0.2.10:3000/api/items?limit=10",
            "method": "GET",
            "scheme": "http",
            "host": "192.0.2.10",
            "port": 3000,
            "path": "/api/items",
            "status_code": 200,
            "title": "Items",
            "server": "nginx/1.24.0 (Ubuntu)",
            "technologies": ["Express"],
            "surface": {
                "query_parameters": ["limit"],
                "links": ["http://192.0.2.10:3000/api/items/1"],
            },
            "summary": "HTTP 200 http://192.0.2.10:3000/api/items title=Items.",
        },
        summary="HTTP 200 http://192.0.2.10:3000/api/items title=Items.",
        task=recon_task,
        evidence_refs=["recon/legacy/httpx.bin"],
    )
    # Simulate the pre-fix state: materialized decisions exist, no follow-ups,
    # and legacy derived metadata is list-shaped/partial.
    for event in (port_event, http_event):
        autonomy.materialize_observation_payload(
            engagement=engagement,
            observation_payload=event.payload,
            source_event_id=event.id,
            decision_key=f"obs:{engagement.id}:{event.id}",
        )
    target = Target.objects.get(engagement=engagement, identifier="192.0.2.10")
    endpoint = Endpoint.objects.get(engagement=engagement, path="/api/items")
    target.metadata = {
        "open_ports": [3000],
        "observed_urls": [endpoint.url],
        "technology_hints": ["Express"],
    }
    target.save(update_fields=["metadata"])
    endpoint.metadata = {
        "status_code": 200,
        "title": "Items",
        "observed_url": endpoint.url,
        "server": '["nginx/1.24.0 (Ubuntu)"]',
        "evidence_refs": ["recon/legacy/httpx.bin"],
    }
    endpoint.technology_hints = []
    endpoint.save(update_fields=["metadata", "technology_hints"])

    before = autonomy.verify_recon_handoff(engagement=engagement)
    issue_types = {issue["type"] for issue in before["issues"]}
    assert before["ok"] is False
    assert "target_inventory_missing_ports" in issue_types
    assert "endpoint_list_shaped_server" in issue_types
    assert "missing_follow_up_task" in issue_types

    repaired = autonomy.repair_observation_handoff(engagement=engagement)
    assert repaired["already_materialized"] == 2
    assert repaired["processed"] == 0
    assert len(repaired["follow_up_task_ids"]) == 2
    target.refresh_from_db()
    endpoint.refresh_from_db()
    assert target.metadata["inventory"]["ports"][0]["port"] == 3000
    assert endpoint.metadata["server"] == "nginx/1.24.0 (Ubuntu)"
    assert endpoint.metadata["query_parameters"] == ["limit"]
    assert endpoint.metadata["parameter_names"] == ["limit"]
    assert endpoint.technology_hints == ["Express"]
    follow_ups = list(
        Task.objects.filter(
            engagement=engagement,
            metadata__source="autonomous_recon_observation",
        ).order_by("assigned_agent")
    )
    assert [task.assigned_agent for task in follow_ups] == [
        "api-testing-agent",
        "web-testing-agent",
    ]
    api_task = follow_ups[0]
    assert api_task.metadata["open_ports"] == [3000]
    assert api_task.metadata["inventory"]["ports"][0]["service"]["name"] == "http"
    assert "params=limit" in api_task.description
    assert "/api/items" in api_task.description
    after = autonomy.verify_recon_handoff(engagement=engagement)
    assert after["ok"] is True

    failed_snapshot = Task.objects.values().get(pk=unrelated.pk)
    event_snapshot = list(
        Event.objects.filter(engagement=engagement, event_type="observation.created")
        .order_by("id")
        .values_list("id", "payload")
    )
    evidence_snapshot = EvidenceArtifact.objects.values().get(pk=evidence.pk)
    task_count = Task.objects.filter(engagement=engagement).count()
    decision_count = OrchestrationDecision.objects.filter(
        engagement=engagement
    ).count()

    again = autonomy.repair_observation_handoff(engagement=engagement)
    assert again["already_materialized"] == 2
    assert again["processed"] == 0
    assert again["follow_up_task_ids"] == []
    assert again["inventory"]["targets_updated"] == []
    assert again["inventory"]["endpoints_updated"] == []
    assert Task.objects.filter(engagement=engagement).count() == task_count
    assert (
        OrchestrationDecision.objects.filter(engagement=engagement).count()
        == decision_count
    )
    assert Task.objects.values().get(pk=unrelated.pk) == failed_snapshot
    assert (
        list(
            Event.objects.filter(
                engagement=engagement, event_type="observation.created"
            )
            .order_by("id")
            .values_list("id", "payload")
        )
        == event_snapshot
    )
    assert EvidenceArtifact.objects.values().get(pk=evidence.pk) == evidence_snapshot
    endpoint.refresh_from_db()
    assert endpoint.metadata["server"] == "nginx/1.24.0 (Ubuntu)"


def test_recon_inventory_merge_normalizes_list_shaped_values_and_is_idempotent():
    from apps.agents.recon_inventory import (
        bound_endpoint_metadata,
        bound_target_metadata,
        merge_endpoint_metadata,
        merge_inventory_metadata,
    )

    port_facts = {
        "record_type": "port",
        "host": "192.0.2.10",
        "port": 443,
        "protocol": "tcp",
        "state": "open",
        "service": {"name": "https", "product": "nginx", "version": "1.24.0"},
        "source": {"tool_id": "nmap", "tool_version": "1.3.0"},
    }
    http_facts = {
        "record_type": "http",
        "url": "https://192.0.2.10/",
        "method": "GET",
        "scheme": "https",
        "host": "192.0.2.10",
        "port": 443,
        "path": "/",
        "status_code": 200,
        "title": "Portal",
        "server": '["nginx/1.24.0"]',
        "technologies": '["React", "Next.js"]',
        "headers": {"connection": ["keep-alive"]},
        "surface": {
            "query_parameters": ["next"],
            "forms": [
                {
                    "method": "POST",
                    "action": "/login",
                    "inputs": [
                        {"name": "password", "type": "password", "value": "secret"},
                    ],
                }
            ],
            "links": ["https://192.0.2.10/dashboard"],
            "js_routes": ["/api/items"],
            "auth_hints": ["login_form"],
        },
        "evidence_refs": ["recon/aa/httpx.bin"],
        "source": {"tool_id": "httpx", "tool_version": "1.4.0"},
    }
    metadata = merge_inventory_metadata(
        {"open_ports": ['[443]']},
        port_facts,
        evidence_refs=["recon/aa/nmap.bin"],
        provenance={"task_id": "task-1"},
    )
    metadata = merge_inventory_metadata(
        metadata,
        http_facts,
        evidence_refs=["recon/aa/httpx.bin"],
        provenance={"task_id": "task-1"},
    )
    first = merge_inventory_metadata(
        metadata,
        http_facts,
        evidence_refs=["recon/aa/httpx.bin"],
        provenance={"task_id": "task-1"},
    )
    assert first == metadata
    assert metadata["open_ports"] == [443]
    port = metadata["inventory"]["ports"][0]
    assert port["service"] == {
        "name": "https",
        "product": "nginx",
        "version": "1.24.0",
    }
    assert port["http"][0]["parameters"] == ["next", "password"]
    assert port["http"][0]["surface"]["js_routes"] == ["/api/items"]
    assert "secret" not in str(metadata)
    techs = {(item["name"], item["source"]) for item in port["technologies"]}
    assert ("nginx", "nmap") in techs
    assert ("React", "httpx") in techs
    assert ("Next.js", "httpx") in techs
    assert len(port["sources"]) == 2
    assert metadata["evidence_refs"] == ["recon/aa/httpx.bin", "recon/aa/nmap.bin"]
    bounded = bound_target_metadata(metadata)
    assert bounded["inventory"]["ports"][0]["port"] == 443
    assert "secret" not in str(bounded)

    legacy_endpoint = {
        "server": '["nginx/1.24.0"]',
        "status_code": "200",
        "query_parameters": '["next"]',
    }
    endpoint_metadata = merge_endpoint_metadata(
        legacy_endpoint, http_facts, evidence_refs=["recon/aa/httpx.bin"]
    )
    again = merge_endpoint_metadata(
        endpoint_metadata, http_facts, evidence_refs=["recon/aa/httpx.bin"]
    )
    assert endpoint_metadata == again
    assert endpoint_metadata["server"] == "nginx/1.24.0"
    assert endpoint_metadata["status_code"] == 200
    assert endpoint_metadata["query_parameters"] == ["next"]
    assert endpoint_metadata["forms"][0]["inputs"] == [
        {"name": "password", "type": "password"}
    ]
    assert "secret" not in str(endpoint_metadata)
    bounded_endpoint = bound_endpoint_metadata(endpoint_metadata)
    assert bounded_endpoint["server"] == "nginx/1.24.0"
    assert bounded_endpoint["forms"][0]["method"] == "POST"


def test_surface_hints_materialize_classified_endpoints_and_all_specialists(engagement):
    from tests.observation_helpers import create_observation_event

    task = Task.objects.create(
        engagement=engagement, title="Recon", assigned_agent="recon-agent"
    )
    event = create_observation_event(
        engagement=engagement,
        observation={
            "summary": "Surface discovery from home page",
            "url": "http://192.0.2.10:3000/",
            "status_code": 200,
            "title": "Juice Shop",
            "surface": {
                "links": [
                    "http://192.0.2.10:3000/rest/products/search?q=apple",
                ],
                "forms": [
                    {
                        "method": "POST",
                        "action": "http://192.0.2.10:3000/rest/user/login",
                        "inputs": [
                            {"name": "email", "type": "email"},
                            {"name": "password", "type": "password"},
                        ],
                    }
                ],
                "js_routes": ["/api/Feedbacks"],
                "scripts": ["http://192.0.2.10:3000/main.js"],
            },
        },
        summary="Surface discovery from home page",
        task=task,
        evidence_refs=["juiceshop/surface/ref.bin"],
    )

    result = autonomy.process_observation_events(engagement=engagement)
    assert result["processed"] == 1
    target = Target.objects.get(engagement=engagement, identifier="192.0.2.10")
    assert not Target.objects.filter(
        engagement=engagement, identifier="evil.example.net"
    ).exists()

    endpoints = {
        (endpoint.method, endpoint.path): endpoint
        for endpoint in Endpoint.objects.filter(engagement=engagement, target=target)
    }
    assert set(endpoints) == {
        ("GET", "/"),
        ("GET", "/rest/products/search"),
        ("POST", "/rest/user/login"),
        ("GET", "/api/Feedbacks"),
        ("GET", "/main.js"),
    }
    assert endpoints[("GET", "/")].metadata["endpoint_class"] == "web"
    assert endpoints[("GET", "/main.js")].metadata["endpoint_class"] == "web"
    assert endpoints[("GET", "/main.js")].metadata["surface_sources"] == ["script"]

    search = endpoints[("GET", "/rest/products/search")]
    assert search.metadata["endpoint_class"] == "api"
    assert search.metadata["surface_sources"] == ["link"]
    assert search.parameters == {"q": ""}

    login = endpoints[("POST", "/rest/user/login")]
    assert login.metadata["endpoint_class"] == "api"
    assert login.metadata["surface_sources"] == ["form"]
    assert set(login.parameters) == {"email", "password"}

    feedbacks = endpoints[("GET", "/api/Feedbacks")]
    assert feedbacks.metadata["endpoint_class"] == "api"
    assert feedbacks.metadata["surface_sources"] == ["js_route"]

    follow_ups = list(
        Task.objects.filter(
            engagement=engagement,
            metadata__source="autonomous_recon_observation",
        ).order_by("assigned_agent")
    )
    assert [item.assigned_agent for item in follow_ups] == [
        "api-testing-agent",
        "web-testing-agent",
    ]
    api_task, web_task = follow_ups
    assert api_task.metadata["target_id"] == str(target.id)
    assert web_task.metadata["target_id"] == str(target.id)
    assert set(api_task.metadata["endpoint_ids"]) == {
        str(search.id),
        str(login.id),
        str(feedbacks.id),
    }
    assert set(web_task.metadata["endpoint_ids"]) == {
        str(endpoints[("GET", "/")].id),
        str(endpoints[("GET", "/main.js")].id),
    }
    assert api_task.depends_on.filter(pk=task.pk).exists()
    assert web_task.depends_on.filter(pk=task.pk).exists()

    event.refresh_from_db()
    assert event.payload["observation"]["surface"]["forms"][0]["inputs"] == [
        {"name": "email", "type": "email"},
        {"name": "password", "type": "password"},
    ]

    second = autonomy.process_observation_events(engagement=engagement)
    assert second["processed"] == 0
    assert Endpoint.objects.filter(engagement=engagement, target=target).count() == 5
    assert (
        Task.objects.filter(
            engagement=engagement,
            metadata__source="autonomous_recon_observation",
        ).count()
        == 2
    )


def test_surface_materialization_enforces_scope_for_untrusted_hints(engagement):
    target = Target.objects.create(
        engagement=engagement,
        kind=Target.Kind.IP,
        identifier="192.0.2.10",
    )
    result = autonomy._materialize_surface_endpoints(
        engagement=engagement,
        observation={
            "summary": "Raw untrusted surface hints",
            "url": "http://192.0.2.10:3000/",
        },
        payload={"summary": "Raw untrusted surface hints"},
        facts={
            "url": "http://192.0.2.10:3000/",
            "surface": {
                "links": [
                    "http://evil.example.net/secret",
                    "/rest/in-scope",
                ],
                "forms": [
                    {
                        "method": "POST",
                        "action": "http://evil.example.net/post",
                        "inputs": [{"name": "x"}],
                    }
                ],
                "js_routes": ["/api/in-scope"],
            },
        },
        discovery_source="recon-agent",
    )
    assert not Target.objects.filter(
        engagement=engagement, identifier="evil.example.net"
    ).exists()
    assert {
        endpoint.path
        for endpoint in Endpoint.objects.filter(engagement=engagement, target=target)
    } == {"/rest/in-scope", "/api/in-scope"}
    assert {
        endpoint.metadata["endpoint_class"]
        for endpoint in Endpoint.objects.filter(engagement=engagement, target=target)
    } == {"api"}
    rejected_targets = {item["target"] for item in result["rejected"]}
    assert "http://evil.example.net/secret" in rejected_targets
    assert "http://evil.example.net/post" in rejected_targets


def test_observation_materialization_reuses_anonymous_endpoint_and_single_coverage_branch(
    engagement,
):
    from apps.agents.recon_coverage import follow_up_branch_key
    from apps.engagements.models import ReconCoverage
    from apps.targets import services as target_services
    from tests.observation_helpers import create_observation_event

    target, _ = target_services.discover_target(
        engagement=engagement,
        actor=None,
        data={"kind": "IP", "identifier": "192.0.2.10"},
    )
    existing, created = target_services.discover_endpoint(
        engagement=engagement,
        actor=None,
        data={
            "target_id": target.id,
            "method": "GET",
            "scheme": "http",
            "host": "192.0.2.10",
            "port": 3000,
            "path": "/api/Feedbacks",
            "auth_context": "anonymous",
            "metadata": {"endpoint_class": "api"},
            "discovery_source": "recon-agent",
        },
    )
    assert created is True

    task = Task.objects.create(
        engagement=engagement, title="Recon", assigned_agent="recon-agent"
    )
    create_observation_event(
        engagement=engagement,
        observation={
            "summary": "Feedbacks endpoint observed",
            "url": "http://192.0.2.10:3000/api/Feedbacks",
            "status_code": 200,
            "auth_context": "",
        },
        summary="Feedbacks endpoint observed",
        task=task,
        evidence_refs=["recon/feedbacks.bin"],
    )
    result = autonomy.process_observation_events(engagement=engagement)
    assert result["processed"] == 1

    endpoints = Endpoint.objects.filter(
        engagement=engagement, target=target, path="/api/Feedbacks"
    )
    assert endpoints.count() == 1
    endpoint = endpoints.get()
    assert endpoint.id == existing.id
    assert endpoint.auth_context == "anonymous"
    assert existing.normalized_key == endpoint.normalized_key

    follow_ups = list(
        Task.objects.filter(
            engagement=engagement,
            metadata__source="autonomous_recon_observation",
        )
    )
    assert len(follow_ups) == 1
    assert follow_ups[0].assigned_agent == "api-testing-agent"
    assert follow_ups[0].metadata["endpoint_ids"] == [str(existing.id)]

    coverage = ReconCoverage.objects.get(
        engagement=engagement,
        stage=ReconCoverage.Stage.FOLLOW_UP,
        agent_role="api",
    )
    assert coverage.variant_auth == "anonymous"
    assert coverage.branch_key == follow_up_branch_key(
        engagement,
        target.id,
        "api",
        scheme="http",
        auth_context="anonymous",
    )
    assert coverage.observed_endpoint_ids == [str(existing.id)]
    assert (
        ReconCoverage.objects.filter(
            engagement=engagement, stage=ReconCoverage.Stage.FOLLOW_UP
        ).count()
        == 1
    )


def test_direct_discovery_reuses_observation_materialized_anonymous_endpoint(engagement):
    from apps.targets import services as target_services
    from tests.observation_helpers import create_observation_event

    task = Task.objects.create(
        engagement=engagement, title="Recon", assigned_agent="recon-agent"
    )
    create_observation_event(
        engagement=engagement,
        observation={
            "summary": "Version endpoint observed",
            "url": "http://192.0.2.10:3000/rest/admin/application-version",
            "status_code": 200,
        },
        summary="Version endpoint observed",
        task=task,
    )
    autonomy.process_observation_events(engagement=engagement)
    target = Target.objects.get(engagement=engagement, identifier="192.0.2.10")
    materialized = Endpoint.objects.get(
        engagement=engagement,
        target=target,
        path="/rest/admin/application-version",
    )
    assert materialized.auth_context == "anonymous"

    reused, created = target_services.discover_endpoint(
        engagement=engagement,
        actor=None,
        data={
            "target_id": target.id,
            "method": "GET",
            "scheme": "http",
            "host": "192.0.2.10",
            "port": 3000,
            "path": "/rest/admin/application-version",
            "auth_context": "anonymous",
            "discovery_source": "recon-agent",
        },
    )
    assert created is False
    assert reused.id == materialized.id
    assert (
        Endpoint.objects.filter(
            engagement=engagement,
            target=target,
            path="/rest/admin/application-version",
        ).count()
        == 1
    )


def test_legacy_blank_auth_coverage_branch_is_reused_for_anonymous_endpoint(engagement):
    from apps.agents.recon_coverage import find_or_create_follow_up_coverage
    from apps.engagements.models import ReconCoverage
    from apps.targets import services as target_services

    target, _ = target_services.discover_target(
        engagement=engagement,
        actor=None,
        data={"kind": "IP", "identifier": "192.0.2.10"},
    )
    legacy_key = (
        f"followup:{engagement.id}:{target.id}:api:http:default"
    )
    legacy = ReconCoverage.objects.create(
        engagement=engagement,
        stage=ReconCoverage.Stage.FOLLOW_UP,
        branch_key=legacy_key,
        target=target,
        agent_role="api",
        variant_scheme="http",
        variant_auth="",
        observed_hosts=["192.0.2.10"],
    )

    coverage = find_or_create_follow_up_coverage(
        engagement=engagement,
        target=target,
        agent_role="api",
        scheme="http",
        auth_context="anonymous",
    )
    assert coverage.id == legacy.id
    assert (
        ReconCoverage.objects.filter(
            engagement=engagement,
            stage=ReconCoverage.Stage.FOLLOW_UP,
            agent_role="api",
        ).count()
        == 1
    )
