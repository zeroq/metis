import threading
import time
from datetime import timedelta
from types import SimpleNamespace

import pytest
from apps.agents import observability
from apps.agents import services as agent_services
from apps.agents.models import AgentMessage, AgentRun
from apps.engagements.models import Engagement
from apps.events.models import Event
from apps.tasks.models import Task
from django.contrib.auth import get_user_model
from django.utils import timezone
from runtime.providers.base import (
    CompletionResponse,
    ProviderCapabilities,
    ProviderError,
    ProviderInfo,
    ProviderRole,
    StreamingChunk,
    Usage,
)
from runtime.worker import Worker

User = get_user_model()


class ScriptedProvider:
    def __init__(self, handler=None, *, capabilities=None, model="fake-model"):
        self.handler = handler
        self.model = model
        self.requests = []
        self.calls = 0
        self.config = SimpleNamespace(
            provider_id=ProviderRole.OPENAI_COMPATIBLE,
            default_model=model,
            base_url="https://example.invalid/v1",
        )
        self._capabilities = capabilities or ProviderCapabilities(
            streaming=True,
            tool_calling=True,
            structured_output=True,
        )

    def discover(self):
        return ProviderInfo(
            provider_id=ProviderRole.OPENAI_COMPATIBLE,
            model=self.model,
            capabilities=self._capabilities,
            name="Scripted Test Provider",
        )

    def complete(self, request):
        self.calls += 1
        self.requests.append(request)
        if self.handler is not None:
            return self.handler(request, self.calls)
        return CompletionResponse(
            content='{"summary":"Completed by scripted provider","observations":[{"summary":"ok"}]}',
            usage=Usage(prompt_tokens=11, completion_tokens=7, total_tokens=18),
            model=self.model,
            finish_reason="stop",
        )


@pytest.fixture
def people():
    return {
        "lead": User.objects.create_user(username="lead", password="pw"),
    }


@pytest.fixture
def engagement(people):
    return Engagement.objects.create(
        slug="worker-eng",
        name="Worker Engagement",
        status=Engagement.Status.ACTIVE,
        created_by=people["lead"],
    )


def _task(engagement, *, title="Run recon", **kwargs):
    return Task.objects.create(
        engagement=engagement,
        title=title,
        assigned_agent=kwargs.pop("assigned_agent", "recon-agent"),
        **kwargs,
    )


def _worker(provider, **kwargs):
    return Worker(
        worker_id=kwargs.pop("worker_id", "test-worker"),
        provider_factory=lambda: provider,
        **kwargs,
    )


@pytest.mark.django_db(transaction=True)
def test_follow_up_run_receives_persisted_observations_in_prompt_and_metadata(
    engagement,
):
    Event.objects.create(
        engagement=engagement,
        event_type="observation.created",
        payload={
            "kind": "observation",
            "message_id": "obs-1",
            "summary": "Recon found login endpoint",
            "agent_id": "recon-agent",
            "evidence_refs": ["juiceshop/aa/ref.bin"],
            "observation": {
                "summary": "Recon found login endpoint",
                "url": "https://inscope.example.local/login",
                "status_code": 200,
            },
        },
    )
    task = _task(engagement, title="Follow-up web testing", timeout_seconds=30)
    provider = ScriptedProvider()
    worker = _worker(provider)
    assert worker.run_once() == 1
    assert worker.wait_for_idle(timeout=10)

    request = provider.requests[0]
    user_message = next(
        message.content
        for message in request.messages
        if getattr(message, "content", "").startswith("<untrusted_task_context>")
    )
    assert "<untrusted_collaboration_context>" in user_message
    assert "Recon found login endpoint" in user_message
    assert "juiceshop/aa/ref.bin" in user_message
    assert "cannot expand scope" in user_message

    run = AgentRun.objects.get(task=task)
    snapshot = run.metadata["collaboration_context"]
    assert snapshot["counts"]["observations"] == 1
    assert snapshot["observations"][0]["summary"] == "Recon found login endpoint"


@pytest.mark.django_db(transaction=True)
def test_worker_executes_task_with_provenance_usage_and_messages(engagement):
    task = _task(engagement, timeout_seconds=30, max_retries=1)
    provider = ScriptedProvider()
    worker = _worker(provider)
    assert worker.run_once() == 1
    assert worker.wait_for_idle(timeout=10)

    task.refresh_from_db()
    run = AgentRun.objects.get(task=task, attempt_number=1)
    assert task.status == Task.Status.COMPLETED
    assert task.attempt_count == 1
    assert task.claimed_by == ""
    assert run.status == AgentRun.Status.COMPLETED
    assert run.agent_id == "recon-agent"
    assert run.agent_version == "1.1.0"
    assert run.agent_commit_hash
    assert run.agent_role == "recon"
    assert run.provider == "openai_compatible"
    assert run.model == "fake-model"
    assert run.metadata["agent"]["id"] == "recon-agent"
    assert run.metadata["agent"]["commit_hash"] == run.agent_commit_hash
    assert "http-surface-discovery" in run.metadata["skills"]
    assert "httpx" in run.metadata["tools"]
    assert run.metadata["provider"]["config"]["default_model"] == "fake-model"
    assert "api_key" not in str(run.metadata).lower()
    assert run.usage["total_tokens"] == 18
    assert run.output["structured_output"]["summary"] == "Completed by scripted provider"
    assert run.output["summary"] == "Completed by scripted provider"

    assert provider.calls == 1
    request = provider.requests[0]
    assert request.model == "fake-model"
    assert any("<untrusted_task_context>" in getattr(m, "content", "") for m in request.messages)
    assert any("untrusted data" in getattr(m, "content", "") for m in request.messages)

    assert Event.objects.filter(
        event_type="agent_run.started", agent_run_id=run.id, task_id=task.id
    ).exists()
    assert Event.objects.filter(
        event_type="agent_run.completed", agent_run_id=run.id, task_id=task.id
    ).exists()
    progress = AgentMessage.objects.get(agent_run=run, message_type="TASK_STATUS")
    assert progress.payload["task_id"] == str(task.id)
    assert "started attempt 1" in progress.payload["summary"]
    assert Event.objects.filter(
        event_type="agent.message", agent_run_id=run.id
    ).exists()


@pytest.mark.django_db(transaction=True)
def test_retry_is_bounded_and_requeues_until_success(engagement):
    task = _task(engagement, title="Flaky provider", max_retries=2, timeout_seconds=30)

    def handler(request, call_number):
        if call_number < 3:
            raise ProviderError("temporary provider outage token=super-secret")
        return CompletionResponse(
            content='{"summary":"recovered"}',
            usage=Usage(prompt_tokens=1, completion_tokens=2, total_tokens=3),
            model="fake-model",
            finish_reason="stop",
        )

    provider = ScriptedProvider(handler=handler)
    worker = _worker(provider)
    for _ in range(3):
        assert worker.run_once() == 1
        assert worker.wait_for_idle(timeout=10)

    task.refresh_from_db()
    assert task.status == Task.Status.COMPLETED
    assert task.attempt_count == 3
    runs = list(AgentRun.objects.filter(task=task).order_by("attempt_number"))
    assert [run.status for run in runs] == [
        AgentRun.Status.FAILED,
        AgentRun.Status.FAILED,
        AgentRun.Status.COMPLETED,
    ]
    assert [run.attempt_number for run in runs] == [1, 2, 3]
    assert Event.objects.filter(event_type="task.retry_scheduled", task_id=task.id).count() == 2
    assert "super-secret" not in runs[0].error_message


@pytest.mark.django_db(transaction=True)
def test_retries_exhausted_marks_task_failed(engagement):
    task = _task(engagement, title="Always fails", max_retries=1, timeout_seconds=30)

    def handler(request, call_number):
        raise ProviderError("provider unavailable")

    provider = ScriptedProvider(handler=handler)
    worker = _worker(provider)
    for _ in range(2):
        assert worker.run_once() == 1
        assert worker.wait_for_idle(timeout=10)
    task.refresh_from_db()
    assert task.status == Task.Status.FAILED
    assert task.attempt_count == 2
    assert AgentRun.objects.filter(task=task, status=AgentRun.Status.FAILED).count() == 2
    assert not AgentRun.objects.filter(task=task, status__in=["CLAIMED", "RUNNING"]).exists()


@pytest.mark.django_db(transaction=True)
def test_worker_captures_unhandled_execution_failure_on_run(engagement, monkeypatch):
    task = _task(engagement, title="Recon crash", max_retries=0, timeout_seconds=30)

    def explode(**kwargs):
        raise RuntimeError("recon adapter crashed token=super-secret")

    monkeypatch.setattr("runtime.worker.execute_agent_run", explode)
    worker = _worker(ScriptedProvider())
    assert worker.run_once() == 1
    assert worker.wait_for_idle(timeout=10)

    task.refresh_from_db()
    run = AgentRun.objects.get(task=task)
    assert task.status == Task.Status.FAILED
    assert run.status == AgentRun.Status.FAILED
    assert "Unhandled runtime error: RuntimeError: recon adapter crashed" in run.error_message
    assert "super-secret" not in run.error_message


@pytest.mark.django_db(transaction=True)
def test_timeout_marks_run_timed_out(engagement, settings):
    settings.METIS_WORKER_CANCEL_POLL_INTERVAL = 0.02
    task = _task(engagement, title="Slow provider", timeout_seconds=1, max_retries=0)
    release = threading.Event()

    def handler(request, call_number):
        release.wait(5)
        return CompletionResponse(content='{"summary":"too late"}')

    provider = ScriptedProvider(handler=handler)
    worker = _worker(provider)
    started = time.monotonic()
    assert worker.run_once() == 1
    assert worker.wait_for_idle(timeout=5)
    elapsed = time.monotonic() - started
    release.set()

    task.refresh_from_db()
    run = AgentRun.objects.get(task=task)
    assert task.status == Task.Status.FAILED
    assert run.status == AgentRun.Status.TIMED_OUT
    assert "timeout" in run.error_message.lower()
    assert elapsed < 4
    assert Event.objects.filter(event_type="agent_run.timed_out", agent_run_id=run.id).exists()


@pytest.mark.django_db(transaction=True)
def test_cancellation_interrupts_inflight_run(engagement, settings):
    settings.METIS_WORKER_CANCEL_POLL_INTERVAL = 0.02
    task = _task(engagement, title="Cancel me", timeout_seconds=30, max_retries=2)
    started = threading.Event()
    release = threading.Event()

    def handler(request, call_number):
        started.set()
        release.wait(5)
        return CompletionResponse(content='{"summary":"should not be saved"}')

    provider = ScriptedProvider(handler=handler)
    worker = _worker(provider)
    assert worker.run_once() == 1
    assert started.wait(timeout=5)
    Task.objects.filter(pk=task.id).update(status=Task.Status.CANCELLED)
    assert worker.wait_for_idle(timeout=5)
    release.set()

    task.refresh_from_db()
    run = AgentRun.objects.get(task=task)
    assert task.status == Task.Status.CANCELLED
    assert run.status == AgentRun.Status.CANCELLED
    assert task.attempt_count == 1
    assert Event.objects.filter(event_type="agent_run.cancelled", agent_run_id=run.id).exists()


@pytest.mark.django_db(transaction=True)
def test_shutdown_interrupts_active_run_and_allows_recovery(engagement, settings):
    settings.METIS_WORKER_CANCEL_POLL_INTERVAL = 0.02
    task = _task(engagement, title="Shutdown me", timeout_seconds=30, max_retries=2)
    started = threading.Event()
    release = threading.Event()

    def handler(request, call_number):
        started.set()
        release.wait(5)
        return CompletionResponse(content='{"summary":"interrupted"}')

    provider = ScriptedProvider(handler=handler)
    worker = _worker(provider, worker_id="stopping-worker")
    assert worker.run_once() == 1
    assert started.wait(timeout=5)
    worker.request_shutdown()
    assert worker.wait_for_idle(timeout=5)
    release.set()

    task.refresh_from_db()
    run = AgentRun.objects.get(task=task)
    assert task.status == Task.Status.QUEUED
    assert task.claimed_by == ""
    assert run.status == AgentRun.Status.INTERRUPTED
    assert Event.objects.filter(event_type="agent_run.interrupted", agent_run_id=run.id).exists()

    # A restarted worker claims attempt 2 and completes the task.
    restarted = _worker(ScriptedProvider(), worker_id="restarted-worker")
    assert restarted.run_once() == 1
    assert restarted.wait_for_idle(timeout=10)
    task.refresh_from_db()
    assert task.status == Task.Status.COMPLETED
    assert task.attempt_count == 2


@pytest.mark.django_db(transaction=True)
def test_worker_recovers_expired_lease_and_reclaims_task(people, engagement):
    task = _task(engagement, title="Dead worker task", timeout_seconds=30, max_retries=1)
    claimed = agent_services.claim_next_task(worker_id="dead-worker")
    assert claimed is not None
    _stale_task, stale_run = claimed
    AgentRun.objects.filter(pk=stale_run.id).update(
        lease_expires_at=timezone.now() - timedelta(seconds=5)
    )

    provider = ScriptedProvider()
    worker = _worker(provider, worker_id="live-worker")
    assert worker.run_once() == 1
    assert worker.wait_for_idle(timeout=10)

    stale_run.refresh_from_db()
    task.refresh_from_db()
    assert stale_run.status == AgentRun.Status.INTERRUPTED
    assert task.status == Task.Status.COMPLETED
    assert task.attempt_count == 2
    assert AgentRun.objects.filter(task=task, status=AgentRun.Status.COMPLETED).count() == 1


@pytest.mark.django_db(transaction=True)
def test_worker_enforces_concurrency_and_per_engagement_limits(people, engagement):
    other = Engagement.objects.create(
        slug="other-worker-eng",
        name="Other",
        status=Engagement.Status.ACTIVE,
        created_by=people["lead"],
    )
    first = _task(engagement, title="Eng 1 task A")
    second = _task(engagement, title="Eng 1 task B")
    third = _task(other, title="Eng 2 task")

    started_lock = threading.Lock()
    active = 0
    max_active = 0
    started = threading.Event()
    release = threading.Event()
    calls = []

    class BlockingProvider(ScriptedProvider):
        def complete(self, request):
            nonlocal active, max_active
            with started_lock:
                active += 1
                max_active = max(max_active, active)
                calls.append(request)
                started.set()
            try:
                release.wait(5)
                return CompletionResponse(
                    content='{"summary":"done"}',
                    usage=Usage(prompt_tokens=1, completion_tokens=1, total_tokens=2),
                )
            finally:
                with started_lock:
                    active -= 1

    provider = BlockingProvider()
    worker = _worker(
        provider,
        max_concurrency=2,
        engagement_max_concurrency=1,
        poll_interval=0.02,
    )

    assert worker.run_once() == 2
    assert started.wait(timeout=5)
    # Wait until both submitted calls are active inside the provider.
    deadline = time.monotonic() + 5
    while len(calls) < 2 and time.monotonic() < deadline:
        time.sleep(0.01)
    assert len(calls) == 2
    assert worker.run_once() == 0  # worker full and engagement 1 at its limit
    active_tasks = Task.objects.filter(status__in=["CLAIMED", "RUNNING"])
    assert active_tasks.count() == 2
    engagement_counts = {}
    for active_task in active_tasks:
        engagement_counts[active_task.engagement_id] = (
            engagement_counts.get(active_task.engagement_id, 0) + 1
        )
    assert max(engagement_counts.values()) == 1
    assert engagement_counts[first.engagement_id] == 1
    assert engagement_counts[third.engagement_id] == 1
    assert second.status == Task.Status.QUEUED

    release.set()
    assert worker.wait_for_idle(timeout=10)
    assert max_active <= 2

    # A later cycle picks up the remaining task in engagement 1.
    assert worker.run_once() == 1
    assert worker.wait_for_idle(timeout=10)
    assert Task.objects.filter(engagement=engagement, status=Task.Status.COMPLETED).count() == 2
    assert Task.objects.get(pk=third.id).status == Task.Status.COMPLETED


@pytest.mark.django_db(transaction=True)
def test_run_forever_heartbeats_and_stops_gracefully(
    engagement, tmp_path, django_db_blocker
):
    heartbeat = tmp_path / "worker.heartbeat"
    task = _task(engagement, title="Forever worker task", timeout_seconds=30)
    provider = ScriptedProvider()
    stop_event = threading.Event()
    worker = _worker(
        provider,
        worker_id="forever-worker",
        poll_interval=0.02,
        heartbeat_path=heartbeat,
    )
    def target():
        with django_db_blocker.unblock():
            worker.run_forever(stop_event)

    thread = threading.Thread(target=target, daemon=True)
    thread.start()

    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        task.refresh_from_db()
        if task.status == Task.Status.COMPLETED and heartbeat.exists():
            break
        time.sleep(0.02)
    assert task.status == Task.Status.COMPLETED
    assert heartbeat.exists()

    stop_event.set()
    thread.join(timeout=5)
    assert not thread.is_alive()
    assert not heartbeat.exists()


# ---------------------------------------------------------------------------
# Knowledge provenance tests (Phase 5 #24)
# ---------------------------------------------------------------------------


@pytest.mark.django_db(transaction=True)
def test_knowledge_provenance_recorded_on_run(engagement):
    """Knowledge provenance must be recorded on run.metadata["knowledge"].

    This proves versioned knowledge is loaded into the agent run context and
    its Git provenance (version, commit_hash, path) is persisted for audit.
    No secrets leak into metadata.
    """
    task = _task(engagement, title="Knowledge provenance task")
    provider = ScriptedProvider()
    worker = _worker(provider)
    assert worker.run_once() == 1
    assert worker.wait_for_idle(timeout=10)

    task.refresh_from_db()
    run = AgentRun.objects.get(task=task, attempt_number=1)
    metadata = run.metadata or {}
    assert "knowledge" in metadata, metadata
    knowledge = metadata["knowledge"]
    assert isinstance(knowledge, dict) and len(knowledge) >= 1
    for entry_id, prov in knowledge.items():
        assert "version" in prov
        assert "commit_hash" in prov
        assert "path" in prov
        assert prov["path"].startswith("knowledge-base/")
    assert "api_key" not in str(metadata).lower()
    assert "secret" not in str(metadata).lower()
    assert "token" not in str(metadata).lower()

@pytest.mark.django_db(transaction=True)
def test_worker_uses_task_provider_and_model_selection(engagement):
    task = _task(
        engagement,
        title="OpenRouter task",
        timeout_seconds=30,
        max_retries=0,
        provider="openrouter",
        model="anthropic/claude-sonnet-4",
    )
    provider = ScriptedProvider(model="anthropic/claude-sonnet-4")
    provider.config = SimpleNamespace(
        provider_id=ProviderRole.OPENROUTER,
        default_model="anthropic/claude-sonnet-4",
        base_url="https://openrouter.ai/api/v1",
    )
    seen = {}

    def factory(*, provider_id=None, model=None):
        seen["provider_id"] = provider_id
        seen["model"] = model
        return provider

    worker = Worker(
        worker_id="test-worker",
        provider_factory=factory,
        poll_interval=0.01,
    )
    assert worker.run_once() == 1
    assert worker.wait_for_idle(timeout=10)

    assert seen == {
        "provider_id": "openrouter",
        "model": "anthropic/claude-sonnet-4",
    }
    run = AgentRun.objects.get(task=task)
    assert run.provider == "openrouter"
    assert run.model == "anthropic/claude-sonnet-4"
    assert provider.requests[0].model == "anthropic/claude-sonnet-4"
    assert run.metadata["provider"]["id"] == "openrouter"


class StreamingScriptedProvider(ScriptedProvider):
    def __init__(self, chunks, *, model="gpt-4o-mini"):
        super().__init__(model=model)
        self.chunks = chunks

    def complete_stream(self, request):
        self.requests.append(request)
        yield from self.chunks


@pytest.mark.django_db(transaction=True)
def test_worker_streams_run_output_and_records_usage_metrics(engagement, settings):
    settings.METIS_RUNTIME_LIVE_STREAMING = True
    task = _task(
        engagement,
        title="Streaming run",
        timeout_seconds=30,
        max_retries=0,
        provider="openrouter",
        model="gpt-4o-mini",
    )
    provider = StreamingScriptedProvider(
        [
            StreamingChunk(index=0, delta='{"summary":'),
            StreamingChunk(index=1, delta='"streamed evidence"}'),
            StreamingChunk(
                index=2,
                usage=Usage(prompt_tokens=11, completion_tokens=7, total_tokens=18),
                finished=True,
            ),
        ],
        model="gpt-4o-mini",
    )
    worker = _worker(provider)
    assert worker.run_once() == 1
    assert worker.wait_for_idle(timeout=10)

    task.refresh_from_db()
    run = AgentRun.objects.get(task=task, attempt_number=1)
    assert task.status == Task.Status.COMPLETED
    assert run.status == AgentRun.Status.COMPLETED
    assert run.output["summary"] == "streamed evidence"
    assert run.stream_text == '{"summary":"streamed evidence"}'
    assert run.total_tokens == 18
    assert run.estimated_cost_usd > 0
    assert run.latency_ms is not None
    assert run.metrics["provider_calls"]["total"] == 1
    assert run.metrics["provider_calls"]["success"] == 1
    assert run.metrics["pricing"]["source"] == "configured"
    assert Event.objects.filter(
        event_type="agent_run.stream", agent_run_id=run.id
    ).exists()
    assert Event.objects.filter(
        event_type="agent_run.completed", agent_run_id=run.id
    ).exists()


@pytest.mark.django_db(transaction=True)
def test_worker_hard_stop_budget_blocks_provider_call(engagement):
    # Seed usage beyond the configured hard-stop token budget.
    observability.update_budget(
        engagement=engagement,
        actor=None,
        data={"token_budget": 10, "alert_threshold_percent": 50, "hard_stop": True},
        rationale="Hard stop before provider calls.",
    )
    used_task = _task(engagement, title="Used tokens", status=Task.Status.COMPLETED)
    AgentRun.objects.create(
        engagement=engagement,
        task=used_task,
        agent_id="recon-agent",
        agent_role="recon",
        provider="openrouter",
        model="gpt-4o-mini",
        status=AgentRun.Status.COMPLETED,
        usage={"prompt_tokens": 15, "completion_tokens": 0, "total_tokens": 15},
        prompt_tokens=15,
        completion_tokens=0,
        total_tokens=15,
    )
    task = _task(
        engagement,
        title="Blocked by budget",
        timeout_seconds=30,
        max_retries=0,
        provider="openrouter",
        model="gpt-4o-mini",
    )
    provider = ScriptedProvider(model="gpt-4o-mini")
    worker = _worker(provider)
    assert worker.run_once() == 1
    assert worker.wait_for_idle(timeout=10)

    task.refresh_from_db()
    run = AgentRun.objects.get(task=task, attempt_number=1)
    assert provider.calls == 0
    assert task.status == Task.Status.FAILED
    assert run.status == AgentRun.Status.FAILED
    assert "budget" in run.error_message.lower()
    assert run.total_tokens == 0
