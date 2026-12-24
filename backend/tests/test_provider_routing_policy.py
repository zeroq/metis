"""Provider routing, health fallback, and per-engagement model policies (#28)."""

from types import SimpleNamespace

import pytest
from apps.accounts.permissions import EngagementRole
from apps.agents import provider_routing
from apps.agents.models import AgentRun, ProviderHealth, ProviderRoute
from apps.engagements.models import Engagement, EngagementMembership
from apps.tasks.models import Task
from django.contrib.auth import get_user_model
from rest_framework.test import APIClient
from runtime.providers.base import (
    CompletionResponse,
    ProviderCapabilities,
    ProviderError,
    ProviderInfo,
    ProviderRateLimitError,
    ProviderRole,
    Usage,
)
from runtime.worker import Worker

User = get_user_model()


class ScriptedProvider:
    def __init__(
        self, name, handler=None, *, model="test-model", tool_calling=True, streaming=False
    ):
        self.name = name
        self.handler = handler
        self.model = model
        self._tool_calling = tool_calling
        self._streaming = streaming
        self.calls = 0
        self.config = SimpleNamespace(
            provider_id=ProviderRole(name),
            default_model=model,
            base_url="https://example.invalid/v1",
        )

    def discover(self):
        return ProviderInfo(
            provider_id=ProviderRole(self.name),
            model=self.model,
            capabilities=ProviderCapabilities(
                streaming=self._streaming,
                tool_calling=self._tool_calling,
                structured_output=True,
            ),
            name=self.name,
        )

    def complete(self, request):
        self.calls += 1
        if self.handler is not None:
            return self.handler(request, self.calls)
        return CompletionResponse(
            content='{"summary":"completed by fallback"}',
            usage=Usage(prompt_tokens=2, completion_tokens=3, total_tokens=5),
            model=self.model,
            finish_reason="stop",
        )


@pytest.mark.django_db
def test_model_policy_api_validation_and_authorization():
    lead = User.objects.create_user(username="route-lead", password="pw")
    operator = User.objects.create_user(username="route-op", password="pw")
    outsider = User.objects.create_user(username="route-out", password="pw")
    engagement = Engagement.objects.create(
        slug="route-eng", name="Route Eng", created_by=lead, status=Engagement.Status.ACTIVE
    )
    EngagementMembership.objects.create(
        engagement=engagement, user=operator, role=EngagementRole.OPERATOR
    )
    client = APIClient()
    client.force_authenticate(user=lead)
    policy = {
        "default_provider": "openrouter",
        "default_model": "openrouter/auto",
        "allowed_providers": ["openrouter", "openai_compatible"],
        "role_routes": {
            "recon": {"provider": "openrouter", "model": "recon-model", "priority": 5}
        },
        "capability_routes": {
            "reasoning": {"provider": "openrouter", "model": "reasoning-model"}
        },
        "fallback_routes": [
            {"provider": "openai_compatible", "model": "fallback-model"}
        ],
    }
    response = client.put(
        "/api/engagements/route-eng/model-policy/",
        {"model_policy": policy, "rationale": "Explicit routing policy."},
        format="json",
    )
    assert response.status_code == 200, response.data
    assert response.data["model_policy"]["role_routes"]["recon"]["model"] == "recon-model"
    engagement.refresh_from_db()
    assert engagement.model_policy["fallback_routes"][0]["provider"] == "openai_compatible"
    assert engagement.audit_events.filter(action="MODEL_POLICY_UPDATED").count() == 1

    invalid = client.put(
        "/api/engagements/route-eng/model-policy/",
        {"model_policy": {"default_provider": "not-a-provider"}},
        format="json",
    )
    assert invalid.status_code == 400
    invalid_key = client.put(
        "/api/engagements/route-eng/model-policy/",
        {"model_policy": {"unexpected": True}},
        format="json",
    )
    assert invalid_key.status_code == 400

    op_client = APIClient()
    op_client.force_authenticate(user=operator)
    assert op_client.get("/api/engagements/route-eng/model-policy/").status_code == 200
    assert (
        op_client.put(
            "/api/engagements/route-eng/model-policy/",
            {"model_policy": policy},
            format="json",
        ).status_code
        == 403
    )
    out_client = APIClient()
    out_client.force_authenticate(user=outsider)
    assert out_client.get("/api/engagements/route-eng/model-policy/").status_code == 404


@pytest.mark.django_db
def test_route_candidate_resolution_order_and_allowed_providers():
    lead = User.objects.create_user(username="order-lead", password="pw")
    engagement = Engagement.objects.create(
        slug="order-eng", name="Order Eng", created_by=lead, status=Engagement.Status.ACTIVE
    )
    engagement.model_policy = {
        "default_provider": "openai_compatible",
        "default_model": "default-model",
        "allowed_providers": ["openrouter", "openai_compatible"],
        "role_routes": {
            "recon": {"provider": "openrouter", "model": "role-model", "priority": 1}
        },
        "capability_routes": {
            "reasoning": {"provider": "openrouter", "model": "cap-model", "priority": 2}
        },
        "fallback_routes": [
            {"provider": "openai_compatible", "model": "fallback-model"},
            {"provider": "anthropic", "model": "blocked-model"},
        ],
    }
    engagement.save()
    ProviderRoute.objects.create(
        name="global-recon", agent_role="recon", provider="openrouter",
        model="global-model", priority=50,
    )

    candidates, excluded = provider_routing.resolve_route_candidates(
        engagement=engagement,
        agent_role="recon",
        capability_tier="reasoning",
    )
    ordered = [(c["provider"], c["model"]) for c in candidates]
    assert ordered[0] == ("openrouter", "role-model")
    assert ordered[1] == ("openrouter", "cap-model")
    assert ("openai_compatible", "default-model") in ordered
    assert ("openrouter", "global-model") in ordered
    default_index = ordered.index(("openai_compatible", "default-model"))
    global_index = ordered.index(("openrouter", "global-model"))
    fallback_index = ordered.index(("openai_compatible", "fallback-model"))
    assert default_index < global_index < fallback_index
    assert any(
        item["provider"] == "anthropic" and "allowed_providers" in item["reason"]
        for item in excluded
    )
    assert not any(c["provider"] == "anthropic" for c in candidates)

    # Task override comes first and bypasses role/capability defaults.
    task_candidates, _ = provider_routing.resolve_route_candidates(
        engagement=engagement,
        agent_role="recon",
        capability_tier="reasoning",
        requested_provider="openai_compatible",
        requested_model="task-model",
    )
    assert task_candidates[0]["source"] == "task"
    assert task_candidates[0]["provider"] == "openai_compatible"
    assert task_candidates[0]["model"] == "task-model"


@pytest.mark.django_db
def test_provider_health_failure_cooldown_and_success_reset(settings):
    settings.METIS_PROVIDER_FAILURE_THRESHOLD = 2
    settings.METIS_PROVIDER_COOLDOWN_SECONDS = 30
    health = provider_routing.record_provider_failure(
        "openrouter", "m1", error_type="RateLimit", reason="slow down", rate_limited=False
    )
    assert health.status == ProviderHealth.Status.DEGRADED
    assert health.consecutive_failures == 1
    health = provider_routing.record_provider_failure(
        "openrouter", "m1", error_type="RateLimit", reason="slow down"
    )
    assert health.status == ProviderHealth.Status.UNAVAILABLE
    assert health.cooldown_until is not None
    assert provider_routing.provider_in_cooldown("openrouter", "m1") is True
    # A rate limit triggers immediate cooldown.
    rate_limited = provider_routing.record_provider_failure(
        "openai_compatible", "m2", error_type="RateLimit", reason="429", rate_limited=True
    )
    assert rate_limited.status == ProviderHealth.Status.UNAVAILABLE
    assert provider_routing.provider_in_cooldown("openai_compatible", "m2") is True
    reset = provider_routing.record_provider_success("openrouter", "m1")
    assert reset.status == ProviderHealth.Status.HEALTHY
    assert reset.consecutive_failures == 0
    assert reset.cooldown_until is None
    assert provider_routing.provider_in_cooldown("openrouter", "m1") is False


@pytest.mark.django_db
def test_provider_route_and_health_api_permissions():
    staff = User.objects.create_user(username="route-staff", password="pw", is_staff=True)
    regular = User.objects.create_user(username="route-regular", password="pw")
    client = APIClient()
    client.force_authenticate(user=regular)
    payload = {
        "name": "global-route",
        "agent_role": "recon",
        "provider": "openrouter",
        "model": "route-model",
        "priority": 10,
        "required_capabilities": ["tool_calling"],
    }
    assert client.post("/api/provider-routes/", payload, format="json").status_code == 403
    assert client.get("/api/provider-routes/").status_code == 200
    assert client.get("/api/provider-health/").status_code == 200

    client.force_authenticate(user=staff)
    created = client.post("/api/provider-routes/", payload, format="json")
    assert created.status_code == 201, created.data
    route_id = created.data["id"]
    bad = client.post(
        "/api/provider-routes/",
        {**payload, "name": "bad", "provider": "unknown-provider"},
        format="json",
    )
    assert bad.status_code == 400
    updated = client.patch(
        f"/api/provider-routes/{route_id}/", {"enabled": False}, format="json"
    )
    assert updated.status_code == 200
    assert updated.data["enabled"] is False
    assert client.delete(f"/api/provider-routes/{route_id}/").status_code == 204

    ProviderHealth.objects.create(
        provider="openrouter", model="route-model",
        status=ProviderHealth.Status.DEGRADED, consecutive_failures=1,
    )
    health = client.get("/api/provider-health/", {"provider": "openrouter"})
    assert health.status_code == 200
    assert len(health.data["results"]) == 1
    assert health.data["results"][0]["status"] == "DEGRADED"


@pytest.mark.django_db(transaction=True)
def test_runtime_falls_back_on_rate_limit_and_records_route_metadata():
    lead = User.objects.create_user(username="fallback-lead", password="pw")
    engagement = Engagement.objects.create(
        slug="fallback-eng",
        name="Fallback Eng",
        created_by=lead,
        status=Engagement.Status.ACTIVE,
    )
    engagement.model_policy = {
        "default_provider": "openrouter",
        "default_model": "primary-model",
        "fallback_routes": [
            {"provider": "openai_compatible", "model": "fallback-model"}
        ],
    }
    engagement.save()
    task = Task.objects.create(
        engagement=engagement,
        title="Fallback task",
        assigned_agent="recon-agent",
        timeout_seconds=30,
        max_retries=0,
    )

    created = {}

    def handler(request, call_number):
        raise ProviderRateLimitError(message="rate limited", retry_after=5.0)

    def factory(*, provider_id=None, model=None, secret_resolver=None):
        provider = ScriptedProvider(
            provider_id,
            handler=handler if provider_id == "openrouter" else None,
            model=model or "test-model",
        )
        created[provider_id] = provider
        return provider

    worker = Worker(
        worker_id="fallback-worker",
        provider_factory=factory,
        poll_interval=0.01,
    )
    assert worker.run_once() == 1
    assert worker.wait_for_idle(timeout=10)

    task.refresh_from_db()
    assert task.status == Task.Status.COMPLETED
    run = AgentRun.objects.get(task=task)
    assert run.status == AgentRun.Status.COMPLETED
    assert run.provider == "openai_compatible"
    assert run.model == "fallback-model"
    route = run.metadata["provider"]["route"]
    assert route["selected_provider"] == "openai_compatible"
    assert route["selected_model"] == "fallback-model"
    assert route["fallback_used"] is True
    assert "rate limit" in route["fallback_reason"].lower()
    assert route["attempts"][0]["provider"] == "openrouter"
    assert route["attempts"][0]["error_type"] == "ProviderRateLimitError"
    assert created["openai_compatible"].calls == 1
    health = ProviderHealth.objects.get(provider="openrouter", model="primary-model")
    assert health.failure_count == 1
    assert health.cooldown_until is not None


@pytest.mark.django_db(transaction=True)
def test_runtime_falls_back_when_primary_provider_configuration_fails():
    lead = User.objects.create_user(username="cfg-lead", password="pw")
    engagement = Engagement.objects.create(
        slug="cfg-eng",
        name="Config Fallback Eng",
        created_by=lead,
        status=Engagement.Status.ACTIVE,
    )
    engagement.model_policy = {
        "default_provider": "openrouter",
        "default_model": "primary-model",
        "fallback_routes": [
            {"provider": "openai_compatible", "model": "fallback-model"}
        ],
    }
    engagement.save()
    task = Task.objects.create(
        engagement=engagement,
        title="Config fallback task",
        assigned_agent="recon-agent",
        timeout_seconds=30,
        max_retries=0,
    )

    def factory(*, provider_id=None, model=None, secret_resolver=None):
        if provider_id == "openrouter":
            raise ProviderError("api key missing and no secret manager")
        return ScriptedProvider(provider_id, model=model or "test-model")

    worker = Worker(
        worker_id="cfg-worker",
        provider_factory=factory,
        poll_interval=0.01,
    )
    assert worker.run_once() == 1
    assert worker.wait_for_idle(timeout=10)
    task.refresh_from_db()
    assert task.status == Task.Status.COMPLETED
    run = AgentRun.objects.get(task=task)
    assert run.provider == "openai_compatible"
    assert run.model == "fallback-model"
    route = run.metadata["provider"]["route"]
    assert route["fallback_used"] is True
    assert route["fallback_reason"]
    assert route["attempts"][0]["outcome"] == "configuration_error"


@pytest.mark.django_db(transaction=True)
def test_runtime_falls_back_when_provider_lacks_required_capability():
    lead = User.objects.create_user(username="cap-lead", password="pw")
    engagement = Engagement.objects.create(
        slug="cap-eng",
        name="Capability Eng",
        created_by=lead,
        status=Engagement.Status.ACTIVE,
    )
    engagement.model_policy = {
        "default_provider": "openrouter",
        "default_model": "no-tools-model",
        "fallback_routes": [
            {
                "provider": "openai_compatible",
                "model": "tool-model",
                "required_capabilities": ["tool_calling"],
            }
        ],
        "role_routes": {
            "recon": {
                "provider": "openrouter",
                "model": "no-tools-model",
                "required_capabilities": ["tool_calling"],
            }
        },
    }
    engagement.save()
    task = Task.objects.create(
        engagement=engagement,
        title="Capability task",
        assigned_agent="recon-agent",
        timeout_seconds=30,
        max_retries=0,
    )

    def factory(*, provider_id=None, model=None, secret_resolver=None):
        if provider_id == "openrouter":
            return ScriptedProvider(
                "openrouter",
                model=model or "no-tools-model",
                tool_calling=False,
            )
        return ScriptedProvider(
            "openai_compatible",
            model=model or "tool-model",
            tool_calling=True,
        )

    worker = Worker(
        worker_id="cap-worker",
        provider_factory=factory,
        poll_interval=0.01,
    )
    assert worker.run_once() == 1
    assert worker.wait_for_idle(timeout=10)
    task.refresh_from_db()
    assert task.status == Task.Status.COMPLETED
    run = AgentRun.objects.get(task=task)
    assert run.provider == "openai_compatible"
    assert run.model == "tool-model"
    route = run.metadata["provider"]["route"]
    assert route["fallback_used"] is True
    assert route["attempts"][0]["outcome"] == "capability_mismatch"
    assert route["attempts"][0]["error_type"] == "ProviderCapabilityError"
    assert route["fallback_reason"]
