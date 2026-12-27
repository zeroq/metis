"""Operator-configurable global model provider defaults (#63).

Precedence for default model selection (highest first):

1. Explicit per-task ``provider`` / ``model`` override.
2. Engagement ``model_policy`` role/capability/default routes.
3. Global explicit provider routes and engagement fallback routes.
4. UI-configured global defaults persisted in SQLite (this module).
5. Environment ``METIS_DEFAULT_PROVIDER`` / ``METIS_DEFAULT_MODEL`` fallback.

Secrets are resolved by reference at runtime and are never stored or returned
by this module; only configured/missing availability is exposed.
"""

from __future__ import annotations

import os

from apps.events.sanitize import sanitize_text
from django.conf import settings
from django.db import OperationalError, ProgrammingError, transaction
from django.utils import timezone
from rest_framework.exceptions import ValidationError

from .models import ProviderDefault, ProviderDefaultAuditEvent

SOURCE_LABELS = {
    "task": "Per-task override",
    "task_model_override": "Per-task override",
    "engagement.role": "Engagement policy",
    "engagement.capability": "Engagement policy",
    "engagement.default": "Engagement policy",
    "global_route": "Global route",
    "engagement.fallback": "Engagement fallback",
    "ui_default": "UI config",
    "environment_default": "Environment fallback",
    "default_factory": "Runtime default",
}

PRECEDENCE = [
    "Per-task explicit provider/model override",
    "Engagement model_policy role/capability/default routes",
    "Global explicit provider routes and engagement fallback routes",
    "UI-configured global defaults",
    "Environment METIS_DEFAULT_PROVIDER / METIS_DEFAULT_MODEL fallback",
]


def supported_provider_ids() -> tuple[str, ...]:
    try:
        from runtime.providers.registry import SUPPORTED_PROVIDER_IDS

        return tuple(SUPPORTED_PROVIDER_IDS)
    except Exception:  # noqa: BLE001 - pragma: no cover - defensive fallback
        return ("openai_compatible", "openrouter")


def _error_message(exc: ValidationError) -> str:
    detail = getattr(exc, "detail", None)
    if isinstance(detail, dict):
        parts = []
        for field, value in detail.items():
            if isinstance(value, (list, tuple)):
                text = " ".join(str(item) for item in value)
            else:
                text = str(value)
            parts.append(f"{field}: {text}")
        return " ".join(parts)
    if isinstance(detail, (list, tuple)):
        return " ".join(str(item) for item in detail)
    return str(detail or exc)


def clean_provider_defaults(default_provider, default_model) -> tuple[str, str]:
    """Validate a UI global default pair; blank/blank clears the override."""
    provider = (default_provider or "").strip()
    model = (default_model or "").strip()
    if not provider and not model:
        return "", ""
    supported = supported_provider_ids()
    if not provider:
        raise ValidationError(
            {
                "default_provider": "Default provider is required when a default model is set."
            }
        )
    if provider not in supported:
        raise ValidationError(
            {
                "default_provider": (
                    f"Unsupported provider '{provider}'. "
                    f"Choose one of {sorted(supported)}."
                )
            }
        )
    if not model:
        raise ValidationError(
            {
                "default_model": (
                    "Default model is required when a default provider is configured."
                )
            }
        )
    if len(model) > 160:
        raise ValidationError(
            {"default_model": "Default model must be at most 160 characters."}
        )
    if any(ord(char) < 32 or ord(char) == 127 for char in model):
        raise ValidationError(
            {"default_model": "Default model may not contain control characters."}
        )
    return provider, model


def _get_record() -> ProviderDefault | None:
    try:
        return ProviderDefault.objects.filter(pk=ProviderDefault.SINGLETON_ID).first()
    except (OperationalError, ProgrammingError):
        return None


def _stored_values() -> tuple[dict, str]:
    record = _get_record()
    if record is None:
        return (
            {
                "default_provider": "",
                "default_model": "",
                "updated_by": None,
                "updated_at": None,
            },
            "",
        )
    raw_provider = (record.default_provider or "").strip()
    raw_model = (record.default_model or "").strip()
    error = ""
    if raw_provider or raw_model:
        try:
            raw_provider, raw_model = clean_provider_defaults(
                raw_provider, raw_model
            )
        except ValidationError as exc:
            error = _error_message(exc)
    return (
        {
            "default_provider": raw_provider,
            "default_model": raw_model,
            "updated_by": (
                record.updated_by.get_username() if record.updated_by_id else None
            ),
            "updated_at": (
                record.updated_at.isoformat() if record.updated_at else None
            ),
        },
        error,
    )


def get_ui_default_candidate() -> dict | None:
    """Return the valid persisted UI default pair, or None when unset/invalid.

    Invalid persisted values are ignored safely so routing falls back to the
    environment default instead of failing every run.
    """
    stored, error = _stored_values()
    if error or not stored["default_provider"]:
        return None
    return {
        "provider": stored["default_provider"],
        "model": stored["default_model"],
    }


def environment_defaults() -> dict:
    return {
        "default_provider": (
            getattr(settings, "METIS_DEFAULT_PROVIDER", "") or "openai_compatible"
        ).strip(),
        "default_model": (
            getattr(settings, "METIS_DEFAULT_MODEL", "") or ""
        ).strip(),
    }


def effective_global_defaults() -> dict:
    stored, error = _stored_values()
    env = environment_defaults()
    if stored["default_provider"] and not error:
        return {
            "default_provider": stored["default_provider"],
            "default_model": stored["default_model"],
            "source": "ui_config",
            "source_label": SOURCE_LABELS["ui_default"],
        }
    return {
        "default_provider": env["default_provider"] or "openai_compatible",
        "default_model": env["default_model"],
        "source": "environment",
        "source_label": SOURCE_LABELS["environment_default"],
    }


def provider_key_name(provider: str) -> str:
    if provider == "openrouter":
        return "OPENROUTER_API_KEY"
    if provider == "openai_compatible":
        return (
            os.environ.get("METIS_OPENAI_API_KEY_ENV")
            or getattr(settings, "METIS_OPENAI_API_KEY_ENV", "")
            or "OPENAI_API_KEY"
        ).strip()
    return f"{provider.upper()}_API_KEY"


def _credential_available(provider: str) -> bool:
    """Check key availability without logging or returning the secret value."""
    from runtime.providers.secrets import resolve_provider_secret

    key_name = provider_key_name(provider)
    try:
        secret = resolve_provider_secret(provider, key_name)
    except Exception:  # noqa: BLE001 - pragma: no cover - defensive check
        secret = None
    if not secret and provider == "openrouter":
        secret = getattr(settings, "OPENROUTER_API_KEY", "") or None
    return bool(secret)


def credential_statuses() -> list[dict]:
    statuses = []
    for provider in supported_provider_ids():
        available = _credential_available(provider)
        statuses.append(
            {
                "provider": provider,
                "key_name": provider_key_name(provider),
                "configured": available,
                "status": "CONFIGURED" if available else "MISSING",
            }
        )
    return statuses


def serialize_change(event: ProviderDefaultAuditEvent) -> dict:
    return {
        "id": str(event.id),
        "actor": event.actor.get_username() if event.actor_id else event.actor_name,
        "actor_name": event.actor_name,
        "action": event.action,
        "previous_provider": event.previous_provider,
        "previous_model": event.previous_model,
        "new_provider": event.new_provider,
        "new_model": event.new_model,
        "rationale": event.rationale,
        "created_at": event.created_at.isoformat(),
    }


def recent_changes(limit: int = 20) -> list[dict]:
    try:
        events = ProviderDefaultAuditEvent.objects.select_related("actor").order_by(
            "-created_at", "-id"
        )[:limit]
    except (OperationalError, ProgrammingError):
        return []
    return [serialize_change(event) for event in events]


def snapshot(
    *,
    can_manage: bool = False,
    engagement=None,
    task=None,
    agent_role: str = "",
    capability_tier: str = "",
) -> dict:
    stored, error = _stored_values()
    env = environment_defaults()
    effective = effective_global_defaults()
    payload = {
        "configured": {
            "default_provider": stored["default_provider"],
            "default_model": stored["default_model"],
            "configured": bool(stored["default_provider"] and not error),
            "valid": not bool(error),
            "validation_error": error,
            "updated_by": stored["updated_by"],
            "updated_at": stored["updated_at"],
        },
        "environment": env,
        "effective": effective,
        "credentials": credential_statuses(),
        "recent_changes": recent_changes(),
        "precedence": PRECEDENCE,
        "can_manage": can_manage,
    }
    if engagement is not None:
        from . import provider_routing

        requested_provider = (getattr(task, "provider", "") or "").strip()
        requested_model = (getattr(task, "model", "") or "").strip()
        payload["resolution"] = provider_routing.effective_route_resolution(
            engagement=engagement,
            agent_role=agent_role,
            capability_tier=capability_tier,
            requested_provider=requested_provider,
            requested_model=requested_model,
        )
    return payload


def update_global_defaults(
    *,
    actor,
    default_provider,
    default_model,
    rationale: str = "",
) -> tuple[ProviderDefault, bool]:
    """Persist global defaults and an audit row when values actually change."""
    provider, model = clean_provider_defaults(default_provider, default_model)
    rationale_text = sanitize_text((rationale or "").strip(), max_length=2000)
    with transaction.atomic():
        record = ProviderDefault.objects.select_for_update().filter(
            pk=ProviderDefault.SINGLETON_ID
        ).first()
        if record is None:
            record = ProviderDefault(id=ProviderDefault.SINGLETON_ID)
        previous_provider = (record.default_provider or "").strip()
        previous_model = (record.default_model or "").strip()
        if previous_provider == provider and previous_model == model:
            return record, False
        record.default_provider = provider
        record.default_model = model
        record.updated_by = actor if getattr(actor, "is_authenticated", False) else None
        record.updated_at = timezone.now()
        record.save()
        ProviderDefaultAuditEvent.objects.create(
            actor=record.updated_by,
            actor_name=(
                actor.get_username()
                if getattr(actor, "is_authenticated", False)
                else ""
            ),
            action=(
                ProviderDefaultAuditEvent.Action.CLEARED
                if not provider
                else ProviderDefaultAuditEvent.Action.UPDATED
            ),
            previous_provider=previous_provider,
            previous_model=previous_model,
            new_provider=provider,
            new_model=model,
            rationale=rationale_text,
        )
    return record, True
