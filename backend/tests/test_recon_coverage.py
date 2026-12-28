"""Recon coverage, normalized follow-up dedupe, retry, and escalation tests (#59)."""

from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from threading import Barrier

import pytest
from apps.agents import autonomy
from apps.agents import services as agent_services
from apps.agents.models import OrchestrationDecision
from apps.agents.recon_coverage import (
    recon_coverage_summary,
    recon_is_complete,
    sync_recon_coverage,
)
from apps.approvals.models import ApprovalRequest
from apps.engagements.models import (
    Engagement,
    EngagementAuditEvent,
    ReconCandidate,
    ReconCoverage,
    ScopeRule,
)
from apps.events.models import Event
from apps.tasks.models import Task
from django.contrib.auth import get_user_model
from django.db import connections
from django.utils import timezone

User = get_user_model()
pytestmark = pytest.mark.django_db


@pytest.fixture
def lead():
    return User.objects.create_user(username="coverage-lead", password="pw")


def _engagement(lead, slug="coverage-eng"):
    return Engagement.objects.create(
        slug=slug,
        name="Coverage Engagement",
        status=Engagement.Status.ACTIVE,
        allowed_tools=["httpx"],
        created_by=lead,
    )


def _rule(engagement, lead, kind, pattern, rule_type="ALLOW"):
    return ScopeRule.objects.create(
        engagement=engagement,
        rule_type=rule_type,
        target_kind=kind,
        pattern=pattern,
        added_by=lead,
    )


def _observation(
    engagement,
    url,
    *,
    summary="Live endpoint observed",
    task=None,
    evidence_refs=None,
):
    return Event.objects.create(
        engagement=engagement,
        event_type="observation.created",
        task_id=task.id if task else None,
        payload={
            "kind": "observation",
            "summary": summary,
            "agent_id": "recon-agent",
            "task_id": str(task.id) if task else None,
            "evidence_refs": evidence_refs or [],
            "observation": {
                "summary": summary,
                "url": url,
                "status_code": 200,
            },
        },
    )


def _follow_up_tasks(engagement):
    return list(
        Task.objects.filter(
            engagement=engagement,
            metadata__source="autonomous_recon_observation",
        ).order_by("created_at", "id")
    )


def test_repeated_observations_merge_into_one_follow_up_task(lead):
    eng = _engagement(lead)
    _rule(eng, lead, ScopeRule.TargetKind.URL_PREFIX, "http://192.0.2.10:3000")
    recon_task = Task.objects.create(
        engagement=eng, title="Recon", assigned_agent="recon-agent"
    )
    first = _observation(
        eng,
        "http://192.0.2.10:3000/",
        summary="Home page observed",
        task=recon_task,
        evidence_refs=["recon/one.bin"],
    )
    second = _observation(
        eng,
        "http://192.0.2.10:3000/",
        summary="Home page observed again",
        task=recon_task,
        evidence_refs=["recon/two.bin"],
    )

    result = autonomy.process_observation_events(engagement=eng)
    assert result["processed"] == 2
    tasks = _follow_up_tasks(eng)
    assert len(tasks) == 1
    task = tasks[0]
    assert task.assigned_agent == "web-testing-agent"
    assert task.status == Task.Status.QUEUED
    assert set(task.metadata["merged_event_ids"]) >= {str(first.id), str(second.id)}
    assert task.metadata["evidence_refs"] == ["recon/one.bin", "recon/two.bin"]
    assert task.metadata["observation_summaries"] == [
        "Home page observed",
        "Home page observed again",
    ]
    assert task.metadata["source_event_id"] == str(first.id)

    coverage = ReconCoverage.objects.get(
        engagement=eng, stage=ReconCoverage.Stage.FOLLOW_UP
    )
    assert coverage.task_id == task.id
    assert coverage.status == ReconCoverage.Status.IN_PROGRESS
    assert coverage.observed_hosts == ["192.0.2.10"]
    assert set(coverage.provenance["event_ids"]) >= {str(first.id), str(second.id)}

    assert OrchestrationDecision.objects.filter(
        engagement=eng,
        action=OrchestrationDecision.Action.FOLLOW_UP_TASK_CREATED,
    ).count() == 1
    assert OrchestrationDecision.objects.filter(
        engagement=eng,
        action=OrchestrationDecision.Action.FOLLOW_UP_TASK_MERGED,
    ).count() >= 1
    assert Event.objects.filter(
        engagement=eng, event_type="task.follow_up_created", task_id=task.id
    ).count() == 1
    assert Task.objects.filter(engagement=eng).count() == 2


def test_new_endpoint_after_completion_enqueues_only_missing_work(lead):
    eng = _engagement(lead)
    _rule(eng, lead, ScopeRule.TargetKind.URL_PREFIX, "http://192.0.2.10:3000")
    _observation(eng, "http://192.0.2.10:3000/", summary="Root observed")
    autonomy.process_observation_events(engagement=eng)
    first_task = _follow_up_tasks(eng)[0]
    first_endpoint_ids = list(first_task.metadata["endpoint_ids"])
    assert len(first_endpoint_ids) == 1

    first_task.status = Task.Status.COMPLETED
    first_task.save(update_fields=["status"])
    sync_recon_coverage(engagement=eng)
    coverage = ReconCoverage.objects.get(
        engagement=eng, stage=ReconCoverage.Stage.FOLLOW_UP
    )
    assert coverage.status == ReconCoverage.Status.COVERED
    assert coverage.delivered_endpoint_ids == first_endpoint_ids
    assert recon_is_complete(eng)

    _observation(eng, "http://192.0.2.10:3000/login", summary="Login observed")
    autonomy.process_observation_events(engagement=eng)
    tasks = _follow_up_tasks(eng)
    assert len(tasks) == 2
    delta_task = next(item for item in tasks if item.id != first_task.id)
    assert delta_task.status == Task.Status.QUEUED
    assert len(delta_task.metadata["endpoint_ids"]) == 1
    assert delta_task.metadata["endpoint_ids"] != first_endpoint_ids
    assert delta_task.metadata["endpoint_ids"][0] not in first_endpoint_ids
    assert delta_task.metadata["supersedes_task_id"] == str(first_task.id)
    assert "http://192.0.2.10:3000/login" in delta_task.scope
    assert "http://192.0.2.10:3000/\n" not in delta_task.scope
    assert delta_task.metadata["observation_summaries"] == ["Login observed"]

    coverage.refresh_from_db()
    assert coverage.task_id == delta_task.id
    assert coverage.status == ReconCoverage.Status.IN_PROGRESS
    assert len(coverage.delivered_endpoint_ids) == 2
    assert set(coverage.delivered_endpoint_ids) >= set(first_endpoint_ids) | set(
        delta_task.metadata["endpoint_ids"]
    )
    assert not recon_is_complete(eng)

    # Another observation for the already-delivered endpoint adds no work.
    _observation(eng, "http://192.0.2.10:3000/login", summary="Login re-observed")
    autonomy.process_observation_events(engagement=eng)
    assert len(_follow_up_tasks(eng)) == 2

    # Completing the delta task covers the branch and the engagement recon.
    delta_task.refresh_from_db()
    delta_task.status = Task.Status.COMPLETED
    delta_task.save(update_fields=["status"])
    sync_recon_coverage(engagement=eng)
    coverage.refresh_from_db()
    assert coverage.status == ReconCoverage.Status.COVERED
    assert recon_is_complete(eng)

    # A further observation for an already-delivered endpoint records explicit
    # reuse/skip and does not reopen or duplicate the completed branch.
    _observation(eng, "http://192.0.2.10:3000/login", summary="Login confirmed")
    autonomy.process_observation_events(engagement=eng)
    assert len(_follow_up_tasks(eng)) == 2
    assert OrchestrationDecision.objects.filter(
        engagement=eng,
        action__in=[
            OrchestrationDecision.Action.FOLLOW_UP_TASK_REUSED,
            OrchestrationDecision.Action.FOLLOW_UP_TASK_SKIPPED,
        ],
    ).exists()


def test_overlapping_and_revised_scope_only_enqueues_missing_work(lead):
    eng = _engagement(lead)
    _rule(eng, lead, ScopeRule.TargetKind.CIDR, "198.51.100.0/30")
    _rule(eng, lead, ScopeRule.TargetKind.CIDR, "198.51.100.1/32")
    autonomy.kickoff_engagement(engagement=eng, actor=lead)
    tasks = list(
        Task.objects.filter(engagement=eng, assigned_agent="recon-agent")
    )
    assert len(tasks) == 2
    assert {task.scope for task in tasks} == {"198.51.100.1", "198.51.100.2"}
    assert ReconCandidate.objects.filter(engagement=eng).count() == 2
    assert ReconCoverage.objects.filter(
        engagement=eng, stage=ReconCoverage.Stage.SCOPE
    ).count() == 2
    shared = ReconCandidate.objects.get(engagement=eng, key="IP:198.51.100.1")
    assert len(shared.sources) == 2

    # Re-running kickoff is idempotent; adding a distinct candidate adds one task.
    assert len(autonomy.kickoff_engagement(engagement=eng, actor=lead)) == 2
    _rule(eng, lead, ScopeRule.TargetKind.CIDR, "198.51.100.5/32")
    assert len(autonomy.kickoff_engagement(engagement=eng, actor=lead)) == 3
    assert (
        Task.objects.filter(
            engagement=eng, assigned_agent="recon-agent"
        ).count()
        == 3
    )
    assert ReconCoverage.objects.filter(
        engagement=eng, stage=ReconCoverage.Stage.SCOPE
    ).count() == 3
    assert OrchestrationDecision.objects.filter(
        engagement=eng,
        action=OrchestrationDecision.Action.KICKOFF_ENQUEUED,
    ).count() == 3
    assert not recon_is_complete(eng)

    for task in Task.objects.filter(engagement=eng, assigned_agent="recon-agent"):
        task.status = Task.Status.COMPLETED
        task.save(update_fields=["status"])
    sync_recon_coverage(engagement=eng)
    summary = recon_coverage_summary(eng)
    assert summary["complete"] is True
    assert summary["counts"][ReconCoverage.Status.COVERED] == 3


def test_scope_candidate_pending_approval_is_blocked_and_visible(lead, settings):
    settings.METIS_RECON_CIDR_HOST_LIMIT = 2
    settings.METIS_RECON_EXPANSION_ABSOLUTE_LIMIT = 8
    eng = _engagement(lead)
    _rule(eng, lead, ScopeRule.TargetKind.CIDR, "198.51.100.0/29")
    assert autonomy.kickoff_engagement(engagement=eng, actor=lead) == []
    candidate = ReconCandidate.objects.get(engagement=eng)
    assert candidate.state == ReconCandidate.State.PENDING_APPROVAL
    approval = ApprovalRequest.objects.get(engagement=eng)
    coverage = ReconCoverage.objects.get(
        engagement=eng, stage=ReconCoverage.Stage.SCOPE
    )
    assert coverage.status == ReconCoverage.Status.BLOCKED
    assert coverage.attention_request_id == approval.id
    summary = recon_coverage_summary(eng)
    assert summary["complete"] is False
    assert summary["blocked"][0]["attention_request_id"] == str(approval.id)
    assert not recon_is_complete(eng)


def test_task_blocked_on_approval_links_attention_and_stays_incomplete(lead):
    eng = _engagement(lead)
    _rule(eng, lead, ScopeRule.TargetKind.URL_PREFIX, "http://192.0.2.10:3000")
    autonomy.kickoff_engagement(engagement=eng, actor=lead)
    task = Task.objects.get(
        engagement=eng, assigned_agent="recon-agent"
    )
    approval = ApprovalRequest.objects.create(
        engagement=eng,
        action_type=ApprovalRequest.ActionType.TOOL_EXECUTION,
        tool_id="httpx",
        action={"targets": ["http://192.0.2.10:3000"]},
        action_fingerprint="blocked-approval",
        rationale="Approval needed before probing.",
        task=task,
        expires_at=timezone.now() + timedelta(minutes=5),
    )
    task.status = Task.Status.WAITING_FOR_APPROVAL
    task.save(update_fields=["status"])

    sync_recon_coverage(engagement=eng)
    coverage = ReconCoverage.objects.get(
        engagement=eng, stage=ReconCoverage.Stage.SCOPE
    )
    assert coverage.status == ReconCoverage.Status.BLOCKED
    assert coverage.attention_request_id == approval.id
    assert not recon_is_complete(eng)
    assert ApprovalRequest.objects.filter(engagement=eng).count() == 1


def test_provider_failure_retries_then_escalates_with_attention(lead):
    eng = _engagement(lead)
    _rule(eng, lead, ScopeRule.TargetKind.URL_PREFIX, "http://192.0.2.10:3000")
    autonomy.kickoff_engagement(engagement=eng, actor=lead)
    task = Task.objects.get(engagement=eng, assigned_agent="recon-agent")
    task.max_retries = 1
    task.save(update_fields=["max_retries"])
    coverage = ReconCoverage.objects.get(
        engagement=eng, stage=ReconCoverage.Stage.SCOPE
    )

    for attempt in (1, 2):
        claimed = agent_services.claim_next_task(worker_id=f"worker-{attempt}")
        assert claimed is not None
        claimed_task, run = claimed
        assert claimed_task.id == task.id
        agent_services.mark_run_running(run=run)
        agent_services.fail_run(
            run_id=run.id, error_message="temporary provider failure"
        )
        sync_recon_coverage(engagement=eng)
        coverage.refresh_from_db()
        task.refresh_from_db()
        if attempt == 1:
            assert task.status == Task.Status.QUEUED
            assert coverage.status == ReconCoverage.Status.RETRYING
            assert coverage.retry_count == 1
            assert not ApprovalRequest.objects.filter(
                engagement=eng,
                action_type=ApprovalRequest.ActionType.HUMAN_ATTENTION,
            ).exists()
        else:
            assert task.status == Task.Status.FAILED
            assert coverage.status == ReconCoverage.Status.FAILED
            assert coverage.retry_count == 2
            attention = ApprovalRequest.objects.get(
                engagement=eng,
                action_type=ApprovalRequest.ActionType.HUMAN_ATTENTION,
            )
            assert coverage.attention_request_id == attention.id
            assert not recon_is_complete(eng)
            assert EngagementAuditEvent.objects.filter(
                engagement=eng,
                action=EngagementAuditEvent.Action.RECON_ESCALATED,
            ).exists()
            assert Event.objects.filter(
                engagement=eng, event_type="recon.coverage.escalated"
            ).exists()
            assert OrchestrationDecision.objects.filter(
                engagement=eng,
                action=OrchestrationDecision.Action.RECON_RETRY_SCHEDULED,
            ).exists()

    # Repeated sweeps are idempotent: one attention request and no new changes.
    attention_count = ApprovalRequest.objects.filter(
        engagement=eng, action_type=ApprovalRequest.ActionType.HUMAN_ATTENTION
    ).count()
    decision_count = OrchestrationDecision.objects.filter(engagement=eng).count()
    sync_recon_coverage(engagement=eng)
    assert (
        ApprovalRequest.objects.filter(
            engagement=eng, action_type=ApprovalRequest.ActionType.HUMAN_ATTENTION
        ).count()
        == attention_count
    )
    assert OrchestrationDecision.objects.filter(engagement=eng).count() == decision_count


def test_completed_recon_with_all_tool_failures_retries_then_escalates(lead):
    eng = _engagement(lead)
    _rule(eng, lead, ScopeRule.TargetKind.URL_PREFIX, "http://192.0.2.10:3000")
    _observation(eng, "http://192.0.2.10:3000/", summary="Observed endpoint")
    autonomy.process_observation_events(engagement=eng)
    task = _follow_up_tasks(eng)[0]
    task.max_retries = 1
    task.save(update_fields=["max_retries"])
    coverage = ReconCoverage.objects.get(
        engagement=eng, stage=ReconCoverage.Stage.FOLLOW_UP
    )

    for attempt in (1, 2):
        claimed = agent_services.claim_next_task(worker_id=f"tool-worker-{attempt}")
        assert claimed is not None
        claimed_task, run = claimed
        assert claimed_task.id == task.id
        agent_services.mark_run_running(run=run)
        agent_services.complete_run(
            run_id=run.id,
            output={
                "tool_results": [
                    {"tool_id": "httpx", "status": "failed", "error": "timeout"},
                    {"tool_id": "nmap", "status": "timed_out"},
                ]
            },
        )
        sync_recon_coverage(engagement=eng)
        coverage.refresh_from_db()
        task.refresh_from_db()
        if attempt == 1:
            assert task.status == Task.Status.QUEUED
            assert coverage.status == ReconCoverage.Status.RETRYING
            assert not ApprovalRequest.objects.filter(
                engagement=eng,
                action_type=ApprovalRequest.ActionType.HUMAN_ATTENTION,
            ).exists()
            assert Event.objects.filter(
                engagement=eng, event_type="task.retry_scheduled", task_id=task.id
            ).count() == 1
        else:
            assert coverage.status == ReconCoverage.Status.FAILED
            assert coverage.retry_count == 2
            attention = ApprovalRequest.objects.get(
                engagement=eng,
                action_type=ApprovalRequest.ActionType.HUMAN_ATTENTION,
            )
            assert coverage.attention_request_id == attention.id
            assert not recon_is_complete(eng)

    attention_count = ApprovalRequest.objects.filter(
        engagement=eng, action_type=ApprovalRequest.ActionType.HUMAN_ATTENTION
    ).count()
    sync_recon_coverage(engagement=eng)
    assert (
        ApprovalRequest.objects.filter(
            engagement=eng, action_type=ApprovalRequest.ActionType.HUMAN_ATTENTION
        ).count()
        == attention_count
    )


def test_completed_recon_with_blocked_tools_escalates_without_retry(lead):
    eng = _engagement(lead)
    _rule(eng, lead, ScopeRule.TargetKind.URL_PREFIX, "http://192.0.2.10:3000")
    _observation(eng, "http://192.0.2.10:3000/", summary="Observed endpoint")
    autonomy.process_observation_events(engagement=eng)
    task = _follow_up_tasks(eng)[0]
    coverage = ReconCoverage.objects.get(
        engagement=eng, stage=ReconCoverage.Stage.FOLLOW_UP
    )
    claimed = agent_services.claim_next_task(worker_id="blocked-worker")
    assert claimed is not None
    _, run = claimed
    agent_services.mark_run_running(run=run)
    agent_services.complete_run(
        run_id=run.id,
        output={"tool_results": [{"tool_id": "httpx", "status": "blocked"}]},
    )
    sync_recon_coverage(engagement=eng)
    coverage.refresh_from_db()
    task.refresh_from_db()
    assert coverage.status == ReconCoverage.Status.BLOCKED
    assert task.status == Task.Status.COMPLETED
    attention = ApprovalRequest.objects.get(
        engagement=eng, action_type=ApprovalRequest.ActionType.HUMAN_ATTENTION
    )
    assert coverage.attention_request_id == attention.id
    assert not recon_is_complete(eng)


@pytest.mark.django_db(transaction=True)
def test_concurrent_observation_sweeps_create_one_follow_up(lead):
    eng = _engagement(lead)
    _rule(eng, lead, ScopeRule.TargetKind.URL_PREFIX, "http://192.0.2.10:3000")
    _observation(eng, "http://192.0.2.10:3000/", summary="Concurrent observed")
    barrier = Barrier(3)

    def sweep(index):
        try:
            fresh = Engagement.objects.get(pk=eng.pk)
            barrier.wait(timeout=10)
            autonomy.process_engagement_workflow(engagement=fresh)
            return "ok"
        finally:
            connections.close_all()

    with ThreadPoolExecutor(max_workers=3) as pool:
        results = list(pool.map(sweep, range(3)))
    assert results == ["ok", "ok", "ok"]
    tasks = _follow_up_tasks(eng)
    assert len(tasks) == 1
    coverage_rows = list(
        ReconCoverage.objects.filter(
            engagement=eng, stage=ReconCoverage.Stage.FOLLOW_UP
        )
    )
    assert len(coverage_rows) == 1
    assert coverage_rows[0].task_id == tasks[0].id
    assert OrchestrationDecision.objects.filter(
        engagement=eng,
        action=OrchestrationDecision.Action.FOLLOW_UP_TASK_CREATED,
    ).count() == 1
    assert Event.objects.filter(
        engagement=eng, event_type="task.follow_up_created"
    ).count() == 1


@pytest.mark.django_db(transaction=True)
def test_concurrent_kickoff_is_idempotent(lead):
    eng = _engagement(lead)
    _rule(eng, lead, ScopeRule.TargetKind.URL_PREFIX, "http://192.0.2.10:3000")
    barrier = Barrier(3)

    def kickoff(_index):
        try:
            fresh = Engagement.objects.get(pk=eng.pk)
            barrier.wait(timeout=10)
            return autonomy.kickoff_engagement(engagement=fresh, actor=None)
        finally:
            connections.close_all()

    with ThreadPoolExecutor(max_workers=3) as pool:
        results = list(pool.map(kickoff, range(3)))
    flattened = {task_id for result in results for task_id in result}
    assert len(flattened) == 1
    assert Task.objects.filter(engagement=eng, assigned_agent="recon-agent").count() == 1
    assert ReconCandidate.objects.filter(engagement=eng).count() == 1
    assert ReconCoverage.objects.filter(
        engagement=eng, stage=ReconCoverage.Stage.SCOPE
    ).count() == 1
    assert OrchestrationDecision.objects.filter(
        engagement=eng,
        action=OrchestrationDecision.Action.KICKOFF_ENQUEUED,
    ).count() == 1
    assert Event.objects.filter(
        engagement=eng, event_type="task.kickoff_enqueued"
    ).count() == 1
