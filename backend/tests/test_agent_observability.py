"""Agent run observability, cost budgets, and run controls (#29)."""

from decimal import Decimal

import pytest
from apps.accounts.permissions import EngagementRole
from apps.agents import observability
from apps.agents.models import AgentRun, BudgetAlert
from apps.engagements.models import Engagement, EngagementMembership
from apps.events.models import Event
from apps.events.services import record_event
from apps.tasks.models import Task
from django.contrib.auth import get_user_model
from rest_framework.exceptions import ValidationError
from rest_framework.test import APIClient

User = get_user_model()

pytestmark = pytest.mark.django_db


def _people():
    return {
        "lead": User.objects.create_user(username="lead-o", password="pw"),
        "operator": User.objects.create_user(username="operator-o", password="pw"),
        "observer": User.objects.create_user(username="observer-o", password="pw"),
        "outsider": User.objects.create_user(username="outsider-o", password="pw"),
    }


def _engagement(people, slug="obs-eng", **kwargs):
    return Engagement.objects.create(
        slug=slug,
        name="Observability Engagement",
        status=Engagement.Status.ACTIVE,
        created_by=people["lead"],
        **kwargs,
    )


def _member(engagement, user, role):
    return EngagementMembership.objects.create(
        engagement=engagement, user=user, role=role
    )


def _run(engagement, *, status=AgentRun.Status.RUNNING, provider="fake", model="gpt-4o-mini"):
    task = Task.objects.create(
        engagement=engagement,
        title="Run task",
        assigned_agent="recon-agent",
        status=Task.Status.RUNNING if status in (AgentRun.Status.RUNNING,) else Task.Status.QUEUED,
        provider=provider,
        model=model,
    )
    return AgentRun.objects.create(
        engagement=engagement,
        task=task,
        agent_id="recon-agent",
        agent_role="recon",
        provider=provider,
        model=model,
        status=status,
        attempt_number=1,
    )


def _client_for(person):
    client = APIClient()
    client.force_authenticate(user=person)
    return client


# ----------------------------------------------------------------- cost


def test_estimate_cost_pricing_tier_and_unpriced_zero():
    rates = observability.pricing_for("openrouter", "claude-3-haiku")
    assert not rates["configured"]
    assert rates["input_per_token"] == Decimal(0)
    assert rates["output_per_token"] == Decimal(0)

    cost = observability.estimate_cost(
        provider="openrouter", model="claude-3-haiku", prompt_tokens=1000, completion_tokens=500
    )
    assert cost == Decimal(0)


def test_estimate_cost_with_configured_pricing(settings):
    settings.METIS_PROVIDER_PRICING = {
        "openrouter/gpt-4o-mini": {
            "input_per_million": "1.50",
            "output_per_million": "6.00",
        }
    }
    cost = observability.estimate_cost(
        provider="openrouter", model="gpt-4o-mini", prompt_tokens=1_000_000, completion_tokens=2_000_000
    )
    assert cost == Decimal("13.50")


def test_usage_for_engagement_and_budget_snapshot():
    people = _people()
    eng = _engagement(people)
    run = _run(eng)
    observability.record_run_usage(
        run_id=run.id,
        usage={"prompt_tokens": 1000, "completion_tokens": 500},
    )
    usage = observability.usage_for_engagement(eng)
    assert usage["prompt_tokens"] == 1000
    assert usage["completion_tokens"] == 500
    assert usage["total_tokens"] == 1500
    # gpt-4o-mini default pricing is configured via METIS_PROVIDER_PRICING_JSON.
    assert usage["estimated_cost_usd"] == Decimal("0.000450")

    snapshot = observability.budget_snapshot(eng)
    # No budget configured yet.
    assert snapshot["configured"] is False
    assert snapshot["blocked"] is False
    assert snapshot["usage"]["total_tokens"] == 1500
    assert snapshot["usage"]["estimated_cost_usd"] == "0.000450"


def test_record_run_usage_persists_tokens_cost_latency():
    people = _people()
    eng = _engagement(people)
    run = _run(eng, provider="openrouter", model="gpt-4o-mini")
    result = observability.record_run_usage(
        run_id=run.id,
        usage={"prompt_tokens": 1000, "completion_tokens": 500},
        latency_ms=420,
        metrics_patch={"provider_calls": {"total": 1}, "retries": {"total": 0}},
    )
    assert result.prompt_tokens == 1000
    assert result.completion_tokens == 500
    assert result.total_tokens == 1500
    assert result.latency_ms == 420
    assert result.estimated_cost_usd == Decimal("0.000450")
    assert result.metrics["provider_calls"]["total"] == 1
    assert result.metrics["pricing"]["source"] == "configured"


# ----------------------------------------------------------------- budgets


def test_budget_update_and_threshold_alert():
    people = _people()
    eng = _engagement(people)
    observability.update_budget(
        engagement=eng,
        actor=people["lead"],
        data={"token_budget": 100, "alert_threshold_percent": 80, "hard_stop": False},
        rationale="Set token budget for observability testing.",
    )
    eng.refresh_from_db()
    budget = eng.agent_budget
    assert budget.token_budget == 100
    assert budget.alert_threshold_percent == 80
    assert Event.objects.filter(
        engagement=eng, event_type="budget.updated"
    ).exists()

    run = _run(eng)
    observability.record_run_usage(
        run_id=run.id,
        usage={"prompt_tokens": 80, "completion_tokens": 0},
    )
    state = observability.evaluate_budget(eng, actor=people["lead"])
    assert state["token_threshold_reached"] is True
    assert state["token_percent"] == 80.0
    # An alert is created either by this call or by record_run_usage's
    # internal budget evaluation; assert one exists regardless of call order.
    assert BudgetAlert.objects.filter(engagement=eng).count() >= 1


def test_hard_stop_blocks_model_calls():
    people = _people()
    eng = _engagement(people)
    observability.update_budget(
        engagement=eng,
        actor=people["lead"],
        data={"token_budget": 100, "hard_stop": True},
        rationale="Hard stop budget.",
    )
    run = _run(eng)
    observability.record_run_usage(
        run_id=run.id,
        usage={"prompt_tokens": 100, "completion_tokens": 0},
    )
    with pytest.raises(observability.BudgetExceededError):
        observability.assert_budget_available(eng)


def test_budget_unconfigured_evaluate_returns_disabled():
    people = _people()
    eng = _engagement(people)
    state = observability.evaluate_budget(eng)
    assert state["configured"] is False
    assert state["blocked"] is False


def test_update_budget_validates_negative_values():
    people = _people()
    eng = _engagement(people)
    with pytest.raises(ValidationError):
        observability.update_budget(
            engagement=eng,
            actor=people["lead"],
            data={"token_budget": -5},
        )
    with pytest.raises(ValidationError):
        observability.update_budget(
            engagement=eng,
            actor=people["lead"],
            data={"alert_threshold_percent": 101},
        )


# ----------------------------------------------------------------- cancel / requeue


def test_cancel_run_cancels_task_and_pending_approvals():
    people = _people()
    eng = _engagement(people)
    run = _run(eng)
    task = run.task
    result = observability.cancel_run_control(
        run_id=run.id, actor=people["lead"], rationale="Operator stopped it."
    )
    assert result.status == AgentRun.Status.CANCELLED
    assert result.finished_at is not None
    task.refresh_from_db()
    assert task.status == Task.Status.CANCELLED
    assert Event.objects.filter(
        engagement=eng, event_type="agent_run.cancelled"
    ).exists()


def test_requeue_failed_run_queues_new_attempt():
    people = _people()
    eng = _engagement(people)
    run = _run(eng, status=AgentRun.Status.FAILED)
    task = run.task
    task.status = Task.Status.FAILED
    task.save(update_fields=["status"])
    result = observability.requeue_run_control(
        run_id=run.id, actor=people["lead"], rationale="Retry after provider error."
    )
    assert result["task"].status == Task.Status.QUEUED
    assert result["run"].status == AgentRun.Status.FAILED
    assert result["next_attempt"] == 1


# ----------------------------------------------------------------- timeline


def test_run_timeline_includes_run_events_and_tool_invocations():
    people = _people()
    eng = _engagement(people)
    run = _run(eng)
    record_event(
        engagement=eng,
        event_type="agent_run.started",
        actor=people["lead"],
        payload={"run_id": str(run.id), "summary": "Run started."},
        agent_run_id=run.id,
        task_id=run.task_id,
    )
    timeline = observability.run_timeline(run)
    assert len(timeline) >= 1
    assert timeline[0]["kind"] == "event"
    assert timeline[0]["event_type"] == "agent_run.started"


# ----------------------------------------------------------------- observability summary


def test_observability_summary_counts_runs_and_usage():
    people = _people()
    eng = _engagement(people)
    run = _run(eng)
    observability.record_run_usage(
        run_id=run.id,
        usage={"prompt_tokens": 1000, "completion_tokens": 1000},
        latency_ms=120,
        metrics_patch={"provider_calls": {"total": 1, "latency_ms_total": 120, "latency_ms_max": 120}},
    )
    summary = observability.observability_summary(eng)
    assert summary["total_runs"] == 1
    assert summary["usage"]["total_tokens"] == 2000
    assert summary["run_counts"][AgentRun.Status.RUNNING] == 1
    assert summary["latency_ms"]["average"] == 120


# ----------------------------------------------------------------- API endpoint authorization


def test_api_observability_and_budget_are_authenticated():
    people = _people()
    eng = _engagement(people)
    client = _client_for(people["lead"])
    obs = client.get(f"/api/engagements/{eng.slug}/agent-runs/observability/")
    assert obs.status_code == 200, obs.content
    budget = client.get(f"/api/engagements/{eng.slug}/agent-budget/")
    assert budget.status_code == 200, budget.content

    outsider = _client_for(people["outsider"])
    assert outsider.get(f"/api/engagements/{eng.slug}/agent-runs/observability/").status_code == 404


def test_api_budget_update_permissions():
    people = _people()
    eng = _engagement(people)
    _member(eng, people["observer"], EngagementRole.OBSERVER)
    _member(eng, people["operator"], EngagementRole.OPERATOR)

    lead = _client_for(people["lead"])
    assert lead.put(
        f"/api/engagements/{eng.slug}/agent-budget/",
        {"token_budget": 500, "hard_stop": True},
        format="json",
    ).status_code == 200

    operator = _client_for(people["operator"])
    assert operator.put(
        f"/api/engagements/{eng.slug}/agent-budget/",
        {"token_budget": 600},
        format="json",
    ).status_code == 200

    observer = _client_for(people["observer"])
    assert observer.put(
        f"/api/engagements/{eng.slug}/agent-budget/",
        {"token_budget": 700},
        format="json",
    ).status_code in (403, 404)


def test_api_cancel_run_and_requeue():
    people = _people()
    eng = _engagement(people)
    run = _run(eng)
    client = _client_for(people["lead"])

    cancelled = client.post(
        f"/api/engagements/{eng.slug}/agent-runs/{run.id}/cancel/",
        {"rationale": "Test cancel."},
        format="json",
    )
    assert cancelled.status_code == 200, cancelled.content
    run.refresh_from_db()
    assert run.status == AgentRun.Status.CANCELLED

    failed = _run(eng, status=AgentRun.Status.FAILED)
    failed_task = failed.task
    failed_task.status = Task.Status.FAILED
    failed_task.save(update_fields=["status"])
    requeued = client.post(
        f"/api/engagements/{eng.slug}/agent-runs/{failed.id}/requeue/",
        {"rationale": "Test requeue."},
        format="json",
    )
    assert requeued.status_code == 200, requeued.content
    failed_task.refresh_from_db()
    assert failed_task.status == Task.Status.QUEUED


def test_api_agent_runs_endpoint_includes_run_fields():
    people = _people()
    eng = _engagement(people)
    run = _run(eng)
    client = _client_for(people["lead"])
    listed = client.get(f"/api/engagements/{eng.slug}/agent-runs/")
    assert listed.status_code == 200
    results = listed.data["results"]
    assert len(results) == 1
    row = results[0]
    assert row["id"] == str(run.id)
    assert row["agent_id"] == "recon-agent"
    assert row["provider"] == "fake"
    assert "estimated_cost_usd" in row


def test_api_agent_run_retrieve_includes_timeline():
    people = _people()
    eng = _engagement(people)
    run = _run(eng)
    client = _client_for(people["lead"])
    detail = client.get(f"/api/engagements/{eng.slug}/agent-runs/{run.id}/")
    assert detail.status_code == 200
    assert "timeline" in detail.data
    assert detail.data["timeline"] is not None


def test_api_agent_run_retrieve_includes_knowledge_used_provenance():
    people = _people()
    eng = _engagement(people)
    run = _run(eng)
    run.metadata = {
        "knowledge": {
            "sql-injection": {
                "version": "1.0.0",
                "commit_hash": "a" * 40,
                "path": "knowledge-base/vulnerability-pattern/sql-injection.yaml",
                "title": "SQL Injection Pattern",
                "category": "vulnerability-pattern",
            }
        }
    }
    run.save(update_fields=["metadata"])
    client = _client_for(people["lead"])
    detail = client.get(f"/api/engagements/{eng.slug}/agent-runs/{run.id}/")
    assert detail.status_code == 200
    assert detail.data["knowledge_used"] == [
        {
            "id": "sql-injection",
            "version": "1.0.0",
            "commit_hash": "a" * 40,
            "path": "knowledge-base/vulnerability-pattern/sql-injection.yaml",
            "title": "SQL Injection Pattern",
            "category": "vulnerability-pattern",
        }
    ]
