"""Global UI-configured provider/model defaults (#63)."""

import json
from types import SimpleNamespace

import pytest
from apps.accounts.permissions import EngagementRole
from apps.agents import provider_defaults, provider_routing
from apps.agents.models import (
    AgentRun,
    ProviderDefault,
    ProviderDefaultAuditEvent,
)
from apps.engagements.models import Engagement, EngagementMembership
from apps.tasks.models import Task
from django.contrib.auth import get_user_model
from rest_framework.test import APIClient
from runtime.providers.base import (
    CompletionResponse,
    ProviderCapabilities,
    ProviderInfo,
    ProviderRole,
    Usage,
)
from runtime.providers.secrets import clear_secret_managers
from runtime.worker import Worker

User = get_user_model()


@pytest.fixture(autouse=True)
def isolated_secret_managers():
    clear_secret_managers()
    yield
    clear_secret_managers()


class ScriptedProvider:
    def __init__(self, name, *, model="test-model", handler=None):
        self.name = name
        self.model = model
        self.handler = handler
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
                streaming=False,
                tool_calling=True,
                structured_output=True,
            ),
            name=self.name,
        )

    def complete(self, request):
        self.calls += 1
        if self.handler is not None:
            return self.handler(request, self.calls)
        return CompletionResponse(
            content='{"summary":"completed"}',
            usage=Usage(prompt_tokens=2, completion_tokens=3, total_tokens=5),
            model=self.model,
            finish_reason="stop",
        )


@pytest.mark.django_db
def test_provider_defaults_api_permissions_validation_audit_and_secrets(
    monkeypatch, settings
):
    secret_value = "sk-sentinel-secret-value-never-returned"
    monkeypatch.setenv("OPENAI_API_KEY", secret_value)
    monkeypatch.setenv("OPENROUTER_API_KEY", "")
    settings.OPENROUTER_API_KEY = ""
    settings.METIS_OPENAI_API_KEY_ENV = "OPENAI_API_KEY"
    settings.METIS_DEFAULT_PROVIDER = "openai_compatible"
    settings.METIS_DEFAULT_MODEL = "gpt-4o-mini"

    staff = User.objects.create_user(
        username="defaults-staff", password="pw", is_staff=True
    )
    regular = User.objects.create_user(username="defaults-regular", password="pw")
    outsider = User.objects.create_user(username="defaults-outsider", password="pw")

    anonymous = APIClient()
    assert anonymous.get("/api/provider-defaults/").status_code in (401, 403)

    client = APIClient()
    client.force_authenticate(user=regular)
    initial = client.get("/api/provider-defaults/")
    assert initial.status_code == 200, initial.data
    assert initial.data["can_manage"] is False
    assert initial.data["configured"]["configured"] is False
    assert initial.data["configured"]["valid"] is True
    assert initial.data["effective"] == {
        "default_provider": "openai_compatible",
        "default_model": "gpt-4o-mini",
        "source": "environment",
        "source_label": "Environment fallback",
    }
    assert initial.data["recent_changes"] == []
    credentials = {item["provider"]: item for item in initial.data["credentials"]}
    assert credentials["openai_compatible"] == {
        "provider": "openai_compatible",
        "key_name": "OPENAI_API_KEY",
        "configured": True,
        "status": "CONFIGURED",
    }
    assert credentials["openrouter"] == {
        "provider": "openrouter",
        "key_name": "OPENROUTER_API_KEY",
        "configured": False,
        "status": "MISSING",
    }
    assert secret_value not in json.dumps(initial.data)
    assert "sk-sentinel" not in json.dumps(initial.data)

    forbidden = client.put(
        "/api/provider-defaults/",
        {
            "default_provider": "openrouter",
            "default_model": "openrouter/auto",
            "rationale": "Not allowed.",
        },
        format="json",
    )
    assert forbidden.status_code == 403
    assert ProviderDefault.objects.count() == 0
    assert ProviderDefaultAuditEvent.objects.count() == 0

    staff_client = APIClient()
    staff_client.force_authenticate(user=staff)

    bad_provider = staff_client.put(
        "/api/provider-defaults/",
        {"default_provider": "anthropic", "default_model": "claude", "rationale": "x"},
        format="json",
    )
    assert bad_provider.status_code == 400
    assert "default_provider" in bad_provider.data

    missing_model = staff_client.put(
        "/api/provider-defaults/",
        {"default_provider": "openrouter", "default_model": "", "rationale": "x"},
        format="json",
    )
    assert missing_model.status_code == 400
    assert "default_model" in missing_model.data

    missing_provider = staff_client.put(
        "/api/provider-defaults/",
        {"default_provider": "", "default_model": "some-model", "rationale": "x"},
        format="json",
    )
    assert missing_provider.status_code == 400
    assert "default_provider" in missing_provider.data

    control_model = staff_client.put(
        "/api/provider-defaults/",
        {
            "default_provider": "openai_compatible",
            "default_model": "bad\nmodel",
            "rationale": "x",
        },
        format="json",
    )
    assert control_model.status_code == 400
    assert "default_model" in control_model.data
    assert ProviderDefaultAuditEvent.objects.count() == 0

    updated = staff_client.put(
        "/api/provider-defaults/",
        {
            "default_provider": "openrouter",
            "default_model": "openrouter/auto",
            "rationale": "Prefer OpenRouter for platform defaults.",
        },
        format="json",
    )
    assert updated.status_code == 200, updated.data
    assert updated.data["changed"] is True
    assert updated.data["configured"]["configured"] is True
    assert updated.data["configured"]["updated_by"] == "defaults-staff"
    assert updated.data["configured"]["updated_at"] is not None
    assert updated.data["effective"] == {
        "default_provider": "openrouter",
        "default_model": "openrouter/auto",
        "source": "ui_config",
        "source_label": "UI config",
    }
    change = updated.data["recent_changes"][0]
    assert change["action"] == "UPDATED"
    assert change["actor"] == "defaults-staff"
    assert change["previous_provider"] == ""
    assert change["previous_model"] == ""
    assert change["new_provider"] == "openrouter"
    assert change["new_model"] == "openrouter/auto"
    assert change["rationale"] == "Prefer OpenRouter for platform defaults."
    assert change["created_at"]
    assert secret_value not in json.dumps(updated.data)
    assert "sk-sentinel" not in json.dumps(updated.data)

    audit_event = ProviderDefaultAuditEvent.objects.get()
    assert audit_event.actor_id == staff.id
    assert audit_event.actor_name == "defaults-staff"
    assert audit_event.created_at is not None
    assert audit_event.previous_provider == ""
    assert audit_event.new_provider == "openrouter"

    no_change = staff_client.put(
        "/api/provider-defaults/",
        {
            "default_provider": "openrouter",
            "default_model": "openrouter/auto",
            "rationale": "Repeated save.",
        },
        format="json",
    )
    assert no_change.status_code == 200
    assert no_change.data["changed"] is False
    assert ProviderDefaultAuditEvent.objects.count() == 1

    cleared = staff_client.put(
        "/api/provider-defaults/",
        {"default_provider": "", "default_model": "", "rationale": "Use env again."},
        format="json",
    )
    assert cleared.status_code == 200, cleared.data
    assert cleared.data["changed"] is True
    assert cleared.data["configured"]["configured"] is False
    assert cleared.data["effective"]["source"] == "environment"
    assert cleared.data["recent_changes"][0]["action"] == "CLEARED"
    assert cleared.data["recent_changes"][0]["previous_provider"] == "openrouter"
    assert cleared.data["recent_changes"][0]["new_provider"] == ""
    assert cleared.data["recent_changes"][0]["rationale"] == "Use env again."
    assert ProviderDefaultAuditEvent.objects.count() == 2

    # Regular authenticated users can read but never update.
    assert client.get("/api/provider-defaults/").status_code == 200
    assert client.put(
        "/api/provider-defaults/",
        {"default_provider": "openrouter", "default_model": "m"},
        format="json",
    ).status_code == 403

    # Outsider access to an engagement-scoped resolution is denied as 404.
    engagement = Engagement.objects.create(
        slug="defaults-eng",
        name="Defaults Eng",
        created_by=staff,
        status=Engagement.Status.ACTIVE,
    )
    EngagementMembership.objects.create(
        engagement=engagement, user=regular, role=EngagementRole.OPERATOR
    )
    outsider_client = APIClient()
    outsider_client.force_authenticate(user=outsider)
    assert (
        outsider_client.get(
            "/api/provider-defaults/", {"engagement": "defaults-eng"}
        ).status_code
        == 404
    )


@pytest.mark.django_db
def test_global_defaults_precedence_and_safe_invalid_fallback(settings):
    settings.METIS_DEFAULT_PROVIDER = "openai_compatible"
    settings.METIS_DEFAULT_MODEL = "env-model"
    lead = User.objects.create_user(username="precedence-lead", password="pw")
    staff = User.objects.create_user(
        username="precedence-staff", password="pw", is_staff=True
    )
    engagement = Engagement.objects.create(
        slug="precedence-eng",
        name="Precedence Eng",
        created_by=lead,
        status=Engagement.Status.ACTIVE,
    )

    # Before UI configuration, environment default is the fallback.
    candidates, _ = provider_routing.resolve_route_candidates(engagement=engagement)
    assert candidates[0]["source"] == "environment_default"
    assert (candidates[0]["provider"], candidates[0]["model"]) == (
        "openai_compatible",
        "env-model",
    )

    # UI config applies without restart on the next resolution.
    provider_defaults.update_global_defaults(
        actor=staff,
        default_provider="openrouter",
        default_model="ui-model",
        rationale="Platform default.",
    )
    candidates, _ = provider_routing.resolve_route_candidates(engagement=engagement)
    assert candidates[0]["source"] == "ui_default"
    assert (candidates[0]["provider"], candidates[0]["model"]) == (
        "openrouter",
        "ui-model",
    )
    assert [item["source"] for item in candidates].count("environment_default") == 1
    assert (
        provider_routing.effective_route_resolution(engagement=engagement)[
            "source_label"
        ]
        == "UI config"
    )

    # Explicit per-task override remains highest precedence.
    task_candidates, _ = provider_routing.resolve_route_candidates(
        engagement=engagement,
        requested_provider="openai_compatible",
        requested_model="task-explicit",
    )
    assert task_candidates[0]["source"] == "task"
    assert (task_candidates[0]["provider"], task_candidates[0]["model"]) == (
        "openai_compatible",
        "task-explicit",
    )
    assert (
        provider_routing.effective_route_resolution(
            engagement=engagement,
            requested_provider="openai_compatible",
            requested_model="task-explicit",
        )["source_label"]
        == "Per-task override"
    )

    # A task model-only override uses the UI default provider.
    model_only, _ = provider_routing.resolve_route_candidates(
        engagement=engagement, requested_model="task-model-only"
    )
    assert model_only[0]["source"] == "task_model_override"
    assert (model_only[0]["provider"], model_only[0]["model"]) == (
        "openrouter",
        "task-model-only",
    )

    # Engagement model policy routes outrank UI defaults.
    engagement.model_policy = {
        "default_provider": "openai_compatible",
        "default_model": "policy-default",
        "allowed_providers": ["openai_compatible", "openrouter"],
        "role_routes": {
            "recon": {"provider": "openai_compatible", "model": "policy-recon"}
        },
        "fallback_routes": [
            {"provider": "openai_compatible", "model": "policy-fallback"}
        ],
    }
    engagement.save()
    policy_candidates, _ = provider_routing.resolve_route_candidates(
        engagement=engagement, agent_role="recon"
    )
    assert policy_candidates[0]["source"] == "engagement.role"
    assert policy_candidates[0]["model"] == "policy-recon"
    assert (
        provider_routing.effective_route_resolution(
            engagement=engagement, agent_role="recon"
        )["source_label"]
        == "Engagement policy"
    )
    # Engagement fallback is part of engagement policy and precedes UI config.
    fallback_candidates, _ = provider_routing.resolve_route_candidates(
        engagement=engagement
    )
    assert fallback_candidates[0]["source"] == "engagement.default"
    assert ("openai_compatible", "policy-fallback") in [
        (item["provider"], item["model"]) for item in fallback_candidates
    ]
    ui_index = next(
        index
        for index, item in enumerate(fallback_candidates)
        if item["source"] == "ui_default"
    )
    fallback_index = next(
        index
        for index, item in enumerate(fallback_candidates)
        if item["model"] == "policy-fallback"
    )
    assert fallback_index < ui_index

    # A model-only task override uses the engagement default provider when set.
    policy_model_only, _ = provider_routing.resolve_route_candidates(
        engagement=engagement, requested_model="policy-task-model"
    )
    assert (policy_model_only[0]["provider"], policy_model_only[0]["model"]) == (
        "openai_compatible",
        "policy-task-model",
    )

    # allowed_providers still constrains UI defaults; fallback remains safe.
    engagement.model_policy = {
        "allowed_providers": ["openai_compatible"],
    }
    engagement.save()
    constrained, excluded = provider_routing.resolve_route_candidates(
        engagement=engagement
    )
    assert constrained[0]["source"] == "environment_default"
    assert any(
        item["source"] == "ui_default"
        and "allowed_providers" in item["reason"]
        for item in excluded
    )

    # Invalid stored values are ignored with a visible validation error.
    ProviderDefault.objects.filter(pk=ProviderDefault.SINGLETON_ID).update(
        default_provider="not-a-provider", default_model="bad-model"
    )
    snapshot = provider_defaults.snapshot()
    assert snapshot["configured"]["valid"] is False
    assert snapshot["configured"]["configured"] is False
    assert "Unsupported provider" in snapshot["configured"]["validation_error"]
    assert snapshot["effective"]["source"] == "environment"
    assert provider_defaults.get_ui_default_candidate() is None
    fallback, _ = provider_routing.resolve_route_candidates(engagement=engagement)
    assert fallback[0]["source"] == "environment_default"


@pytest.mark.django_db
def test_provider_defaults_engagement_and_task_resolution_api():
    lead = User.objects.create_user(username="resolve-lead", password="pw")
    engagement = Engagement.objects.create(
        slug="resolve-eng",
        name="Resolve Eng",
        created_by=lead,
        status=Engagement.Status.ACTIVE,
    )
    engagement.model_policy = {
        "default_provider": "openai_compatible",
        "default_model": "policy-model",
    }
    engagement.save()
    task = Task.objects.create(
        engagement=engagement,
        title="Explicit task",
        assigned_agent="recon-agent",
        provider="openrouter",
        model="task-model",
        timeout_seconds=30,
        max_retries=0,
    )
    client = APIClient()
    client.force_authenticate(user=lead)

    engagement_resolution = client.get(
        "/api/provider-defaults/", {"engagement": "resolve-eng"}
    )
    assert engagement_resolution.status_code == 200, engagement_resolution.data
    resolution = engagement_resolution.data["resolution"]
    assert resolution["provider"] == "openai_compatible"
    assert resolution["model"] == "policy-model"
    assert resolution["source_label"] == "Engagement policy"

    task_resolution = client.get(
        "/api/provider-defaults/",
        {"engagement": "resolve-eng", "task": str(task.id)},
    )
    assert task_resolution.status_code == 200, task_resolution.data
    resolution = task_resolution.data["resolution"]
    assert resolution["provider"] == "openrouter"
    assert resolution["model"] == "task-model"
    assert resolution["source_label"] == "Per-task override"

    bad_task = client.get(
        "/api/provider-defaults/",
        {"engagement": "resolve-eng", "task": "not-a-uuid"},
    )
    assert bad_task.status_code == 400
    assert "task" in bad_task.data


@pytest.mark.django_db(transaction=True)
def test_runtime_uses_ui_defaults_without_altering_running_runs():
    lead = User.objects.create_user(username="runtime-lead", password="pw")
    staff = User.objects.create_user(
        username="runtime-staff", password="pw", is_staff=True
    )
    engagement = Engagement.objects.create(
        slug="runtime-defaults-eng",
        name="Runtime Defaults Eng",
        created_by=lead,
        status=Engagement.Status.ACTIVE,
    )
    provider_defaults.update_global_defaults(
        actor=staff,
        default_provider="openrouter",
        default_model="ui-running-model",
        rationale="Initial UI default.",
    )
    first_task = Task.objects.create(
        engagement=engagement,
        title="First queued task",
        assigned_agent="recon-agent",
        timeout_seconds=30,
        max_retries=0,
    )

    updated_during_run = {"value": False}
    created = {}

    def handler(request, call_number):
        if not updated_during_run["value"]:
            updated_during_run["value"] = True
            provider_defaults.update_global_defaults(
                actor=staff,
                default_provider="openai_compatible",
                default_model="ui-after-change-model",
                rationale="Changed while a run was active.",
            )
        return CompletionResponse(
            content='{"summary":"completed"}',
            usage=Usage(prompt_tokens=2, completion_tokens=3, total_tokens=5),
            model=request.model,
            finish_reason="stop",
        )

    def factory(*, provider_id=None, model=None, secret_resolver=None):
        provider = ScriptedProvider(
            provider_id,
            model=model or "test-model",
            handler=handler if provider_id == "openrouter" else None,
        )
        created[provider_id] = provider
        return provider

    worker = Worker(
        worker_id="defaults-worker",
        provider_factory=factory,
        poll_interval=0.01,
    )
    assert worker.run_once() == 1
    assert worker.wait_for_idle(timeout=10)
    first_task.refresh_from_db()
    assert first_task.status == Task.Status.COMPLETED
    first_run = AgentRun.objects.get(task=first_task)
    assert first_run.provider == "openrouter"
    assert first_run.model == "ui-running-model"
    first_route = first_run.metadata["provider"]["route"]
    assert first_route["selected"]["source"] == "ui_default"
    assert first_route["selected_provider"] == "openrouter"
    assert first_route["selected_model"] == "ui-running-model"

    second_task = Task.objects.create(
        engagement=engagement,
        title="Second queued task",
        assigned_agent="recon-agent",
        timeout_seconds=30,
        max_retries=0,
    )
    assert worker.run_once() == 1
    assert worker.wait_for_idle(timeout=10)
    second_task.refresh_from_db()
    assert second_task.status == Task.Status.COMPLETED
    second_run = AgentRun.objects.get(task=second_task)
    assert second_run.provider == "openai_compatible"
    assert second_run.model == "ui-after-change-model"
    second_route = second_run.metadata["provider"]["route"]
    assert second_route["selected"]["source"] == "ui_default"
    assert second_route["selected_provider"] == "openai_compatible"
    assert second_route["selected_model"] == "ui-after-change-model"
