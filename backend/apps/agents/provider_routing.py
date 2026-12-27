"""Provider/model route resolution, health tracking, and model policies (#28).

The resolver is deterministic and policy-driven. It only inspects persisted
configuration and provider health; concrete provider adapters are instantiated
by the runtime. Selected routes and fallback reasons are recorded in run
metadata for auditability.
"""

from __future__ import annotations

import time
from datetime import timedelta

from apps.engagements.audit import record_audit_event
from apps.engagements.models import EngagementAuditEvent
from apps.engagements.validators import validate_model_policy
from apps.events.sanitize import sanitize_text
from apps.events.services import record_event
from django.conf import settings
from django.db import OperationalError, transaction
from django.db.models import Q
from django.utils import timezone

from . import provider_defaults
from .models import ProviderHealth, ProviderRoute


def _retry_locked(fn, *, max_retries: int = 8):
    for attempt in range(max_retries + 1):
        try:
            return fn()
        except OperationalError as exc:
            if "locked" not in str(exc).lower() or attempt >= max_retries:
                raise
            time.sleep(min(0.02 * (2**attempt), 0.4))


def _route_candidate(
    *,
    source: str,
    provider: str,
    model: str = "",
    priority: int = 100,
    required_capabilities: list[str] | None = None,
    secret_ref: str = "",
    rule_name: str = "",
) -> dict:
    return {
        "source": source,
        "provider": (provider or "").strip(),
        "model": (model or "").strip(),
        "priority": priority,
        "required_capabilities": list(required_capabilities or []),
        "secret_ref": (secret_ref or "").strip(),
        "rule_name": rule_name,
    }


def resolve_route_candidates(
    *,
    engagement,
    agent_role: str = "",
    capability_tier: str = "",
    requested_provider: str = "",
    requested_model: str = "",
) -> tuple[list[dict], list[dict]]:
    """Return ordered route candidates plus a list of excluded route reasons."""
    policy = engagement.model_policy if isinstance(engagement.model_policy, dict) else {}
    allowed = set(policy.get("allowed_providers") or [])
    role = (agent_role or "").strip().lower()
    tier = (capability_tier or "").strip().lower()
    candidates: list[dict] = []
    seen: set[tuple[str, str]] = set()
    excluded: list[dict] = []

    def add(candidate: dict):
        provider = candidate["provider"]
        if not provider:
            return
        if allowed and provider not in allowed:
            excluded.append(
                {
                    "source": candidate["source"],
                    "provider": provider,
                    "model": candidate["model"],
                    "reason": "provider not permitted by engagement model_policy.allowed_providers",
                }
            )
            return
        key = (provider, candidate["model"])
        if key in seen:
            return
        seen.add(key)
        candidates.append(candidate)

    requested_provider = (requested_provider or "").strip()
    requested_model = (requested_model or "").strip()
    if requested_provider:
        add(
            _route_candidate(
                source="task",
                provider=requested_provider,
                model=requested_model,
                priority=0,
            )
        )
    elif requested_model:
        # A model-only task override still uses the policy/UI/environment default
        # provider without expanding or bypassing engagement allowed_providers.
        default_provider = (
            policy.get("default_provider")
            or provider_defaults.effective_global_defaults()["default_provider"]
        )
        add(
            _route_candidate(
                source="task_model_override",
                provider=default_provider,
                model=requested_model,
                priority=0,
            )
        )

    role_route = (policy.get("role_routes") or {}).get(agent_role) or (
        policy.get("role_routes") or {}
    ).get(role)
    if isinstance(role_route, dict):
        add(
            _route_candidate(
                source="engagement.role",
                provider=role_route.get("provider", ""),
                model=role_route.get("model", ""),
                priority=int(role_route.get("priority", 10)),
                required_capabilities=role_route.get("required_capabilities"),
                secret_ref=role_route.get("secret_ref", ""),
                rule_name=f"role:{agent_role or role}",
            )
        )

    capability_route = (policy.get("capability_routes") or {}).get(
        capability_tier
    ) or (policy.get("capability_routes") or {}).get(tier)
    if isinstance(capability_route, dict):
        add(
            _route_candidate(
                source="engagement.capability",
                provider=capability_route.get("provider", ""),
                model=capability_route.get("model", ""),
                priority=int(capability_route.get("priority", 20)),
                required_capabilities=capability_route.get("required_capabilities"),
                secret_ref=capability_route.get("secret_ref", ""),
                rule_name=f"tier:{capability_tier or tier}",
            )
        )

    if policy.get("default_provider"):
        add(
            _route_candidate(
                source="engagement.default",
                provider=policy["default_provider"],
                model=policy.get("default_model", ""),
                priority=30,
                rule_name="engagement.default",
            )
        )

    if ProviderRoute is not None:
        try:
            query = ProviderRoute.objects.filter(enabled=True).filter(
                Q(agent_role="") | Q(agent_role__iexact=agent_role or agent_role)
            ).filter(
                Q(capability_tier="")
                | Q(capability_tier__iexact=capability_tier or capability_tier)
            )
            routes = list(query.order_by("priority", "created_at", "id"))
        except Exception:  # noqa: BLE001 - pragma: no cover - defensive for unmigrated DBs
            routes = []
        # Specific routes (both role and tier) before less specific ones.
        routes.sort(
            key=lambda route: (
                route.priority,
                -(bool(route.agent_role) + bool(route.capability_tier)),
                route.created_at,
            )
        )
        for route in routes:
            add(
                _route_candidate(
                    source="global_route",
                    provider=route.provider,
                    model=route.model,
                    priority=int(route.priority),
                    required_capabilities=route.required_capabilities,
                    rule_name=route.name,
                )
            )

    for index, fallback in enumerate(policy.get("fallback_routes") or []):
        if not isinstance(fallback, dict):
            continue
        add(
            _route_candidate(
                source="engagement.fallback",
                provider=fallback.get("provider", ""),
                model=fallback.get("model", ""),
                priority=1000 + int(fallback.get("priority", index)),
                required_capabilities=fallback.get("required_capabilities"),
                secret_ref=fallback.get("secret_ref", ""),
                rule_name=f"fallback[{index}]",
            )
        )

    # UI-configured global defaults are read on every resolution so queued and
    # newly scheduled tasks pick them up without restarting the worker.
    ui_default = provider_defaults.get_ui_default_candidate()
    if ui_default:
        add(
            _route_candidate(
                source="ui_default",
                provider=ui_default["provider"],
                model=ui_default["model"],
                priority=1500,
                rule_name="ui_default",
            )
        )

    environment_default = provider_defaults.environment_defaults()
    if environment_default["default_provider"]:
        add(
            _route_candidate(
                source="environment_default",
                provider=environment_default["default_provider"],
                model=environment_default["default_model"],
                priority=2000,
                rule_name="environment_default",
            )
        )
    return candidates, excluded


def effective_route_resolution(
    *,
    engagement,
    agent_role: str = "",
    capability_tier: str = "",
    requested_provider: str = "",
    requested_model: str = "",
) -> dict:
    """Bounded read-only description of the effective route for display (#63)."""
    candidates, excluded = resolve_route_candidates(
        engagement=engagement,
        agent_role=agent_role,
        capability_tier=capability_tier,
        requested_provider=requested_provider,
        requested_model=requested_model,
    )
    selected = candidates[0] if candidates else {}
    source = str(selected.get("source") or "")
    return {
        "provider": selected.get("provider", ""),
        "model": selected.get("model", ""),
        "source": source,
        "source_label": provider_defaults.SOURCE_LABELS.get(
            source, source.replace("_", " ").title() if source else ""
        ),
        "rule_name": selected.get("rule_name", ""),
        "excluded_count": len(excluded),
    }


def get_provider_health(provider: str, model: str = "") -> ProviderHealth | None:
    try:
        return ProviderHealth.objects.filter(
            provider=(provider or "").strip(),
            model=(model or "").strip(),
        ).first()
    except Exception:  # noqa: BLE001 - pragma: no cover - defensive
        return None


def provider_in_cooldown(provider: str, model: str = "", *, now=None) -> bool:
    health = get_provider_health(provider, model)
    if health is None or health.cooldown_until is None:
        return False
    now = now or timezone.now()
    return health.cooldown_until > now


def record_provider_success(provider: str, model: str = "") -> ProviderHealth | None:
    provider = (provider or "").strip()
    if not provider:
        return None
    model = (model or "").strip()
    now = timezone.now()

    def apply():
        with transaction.atomic():
            health, _ = ProviderHealth.objects.select_for_update().get_or_create(
                provider=provider, model=model
            )
            health.status = ProviderHealth.Status.HEALTHY
            health.consecutive_failures = 0
            health.success_count = int(health.success_count or 0) + 1
            health.last_success_at = now
            health.last_checked_at = now
            health.cooldown_until = None
            health.last_error_code = ""
            health.last_error_summary = ""
            health.save()
            return health

    try:
        return _retry_locked(apply)
    except Exception:  # noqa: BLE001 - health tracking must not break runs
        return None


def record_provider_failure(
    provider: str,
    model: str = "",
    *,
    error_type: str = "ProviderError",
    reason: str = "",
    rate_limited: bool = False,
) -> ProviderHealth | None:
    provider = (provider or "").strip()
    if not provider:
        return None
    model = (model or "").strip()
    now = timezone.now()
    threshold = max(1, int(getattr(settings, "METIS_PROVIDER_FAILURE_THRESHOLD", 2)))
    cooldown_seconds = max(
        1, int(getattr(settings, "METIS_PROVIDER_COOLDOWN_SECONDS", 60))
    )
    safe_reason = sanitize_text(reason or error_type, max_length=300)

    def apply():
        with transaction.atomic():
            health, _ = ProviderHealth.objects.select_for_update().get_or_create(
                provider=provider, model=model
            )
            health.consecutive_failures = int(health.consecutive_failures or 0) + 1
            health.failure_count = int(health.failure_count or 0) + 1
            health.last_failure_at = now
            health.last_checked_at = now
            health.last_error_code = str(error_type)[:80]
            health.last_error_summary = safe_reason
            if rate_limited or health.consecutive_failures >= threshold:
                health.status = ProviderHealth.Status.UNAVAILABLE
                health.cooldown_until = now + timedelta(seconds=cooldown_seconds)
            else:
                health.status = ProviderHealth.Status.DEGRADED
            health.save()
            return health

    try:
        return _retry_locked(apply)
    except Exception:  # noqa: BLE001 - health tracking must not break runs
        return None


def route_metadata(
    *,
    candidates: list[dict],
    excluded: list[dict],
    requested_provider: str = "",
    requested_model: str = "",
    selected: dict | None = None,
) -> dict:
    """Build safe run metadata for route selection (no secret references)."""
    def public(candidate: dict) -> dict:
        return {
            "source": candidate.get("source", ""),
            "provider": candidate.get("provider", ""),
            "model": candidate.get("model", ""),
            "priority": candidate.get("priority", 100),
            "rule_name": candidate.get("rule_name", ""),
            "required_capabilities": list(
                candidate.get("required_capabilities") or []
            ),
        }

    selected_public = public(selected) if selected else None
    return {
        "requested": {
            "provider": requested_provider or None,
            "model": requested_model or None,
        },
        "selected": selected_public,
        "selected_provider": (selected or {}).get("provider", ""),
        "selected_model": (selected or {}).get("model", ""),
        "candidates": [public(candidate) for candidate in candidates],
        "excluded": [
            {
                "source": item.get("source", ""),
                "provider": item.get("provider", ""),
                "model": item.get("model", ""),
                "reason": str(item.get("reason", ""))[:300],
            }
            for item in excluded
        ],
        "fallback_used": False,
        "fallback_reason": None,
        "attempts": [],
    }


def update_model_policy(*, engagement, actor, policy, rationale: str = ""):
    validated = validate_model_policy(policy)
    before = engagement.model_policy if isinstance(engagement.model_policy, dict) else {}
    if validated == before:
        return engagement
    engagement.model_policy = validated
    engagement.save(update_fields=["model_policy", "updated_at"])
    record_audit_event(
        engagement=engagement,
        actor=actor,
        action=EngagementAuditEvent.Action.MODEL_POLICY_UPDATED,
        target_type="engagement",
        target_id=str(engagement.id),
        summary=f"Updated model routing policy for engagement '{engagement.slug}'.",
        details={"before": before, "after": validated},
        rationale=rationale,
    )
    record_event(
        engagement=engagement,
        event_type="model_policy.updated",
        actor=actor,
        payload={
            "engagement_id": str(engagement.id),
            "before": before,
            "after": validated,
            "summary": "Updated engagement model routing policy.",
        },
    )
    return engagement
