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
