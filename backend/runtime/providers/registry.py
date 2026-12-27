"""Provider registry for model adapters.

Reads configuration from environment variables and instantiates the
appropriate concrete provider adapter.

Environment variables read:
  - ``METIS_DEFAULT_PROVIDER`` / ``METIS_PROVIDER``: Default provider ID.
  - ``METIS_DEFAULT_MODEL`` / ``METIS_OPENAI_MODEL``: Default model name.
  - ``OPENAI_API_KEY`` / ``METIS_OPENAI_API_KEY_ENV``: OpenAI-compatible secret.
  - ``METIS_OPENAI_BASE_URL``: OpenAI-compatible API endpoint.
  - ``OPENROUTER_API_KEY``: OpenRouter secret.
  - ``OPENROUTER_BASE_URL``: OpenRouter origin or API base URL.
"""

from __future__ import annotations

import os
from dataclasses import replace

from .base import ProviderConfigurationError, ProviderRole
from .openai_compatible import OpenAICompatibleProvider, _parse_config
from .openrouter import OpenRouterProvider, OpenRouterProviderConfig, _openrouter_default_model

# Providers that currently have a concrete adapter in this registry. Global
# default configuration validates against this list rather than all future
# ProviderRole enum members.
SUPPORTED_PROVIDER_IDS = ("openai_compatible", "openrouter")


def get_provider(
    provider_id: str | None = None,
    model: str | None = None,
    *,
    secret_resolver=None,
):
    """Create a provider adapter for ``provider_id``, optionally overriding ``model``.

    ``provider_id`` resolution order:
      1. Explicit ``provider_id`` argument.
      2. ``METIS_DEFAULT_PROVIDER`` environment variable.
      3. ``METIS_PROVIDER`` environment variable.
      4. Fallback to ``"openai_compatible"``.

    Raises ``ProviderConfigurationError`` for unknown providers or missing
    credentials.
    """
    if provider_id is None:
        provider_id = (
            os.environ.get("METIS_DEFAULT_PROVIDER")
            or os.environ.get("METIS_PROVIDER")
            or "openai_compatible"
        )

    try:
        role = ProviderRole(provider_id)
    except ValueError:
        supported = [member.value for member in ProviderRole]
        raise ProviderConfigurationError(
            f"Unknown provider ID: '{provider_id}'. Supported providers: {supported}."
        )

    requested_model = (model or "").strip() or None

    if role == ProviderRole.OPENROUTER:
        cfg = OpenRouterProviderConfig(
            base_url=os.environ.get("OPENROUTER_BASE_URL", "").rstrip("/"),
            default_model=requested_model or _openrouter_default_model(),
            timeout_seconds=float(os.environ.get("METIS_PROVIDER_TIMEOUT_SECONDS", "60")),
            max_retries=int(os.environ.get("METIS_PROVIDER_MAX_RETRIES", "2")),
        )
        return OpenRouterProvider(
            config=cfg, model=requested_model, secret_resolver=secret_resolver
        )

    if role == ProviderRole.OPENAI_COMPATIBLE:
        cfg = _parse_config()
        if requested_model:
            cfg = replace(cfg, default_model=requested_model)
        return OpenAICompatibleProvider(
            config=cfg, secret_resolver=secret_resolver
        )

    raise ProviderConfigurationError(
        f"Provider '{role.value}' is not yet supported in the registry. "
        "Supported providers: openai_compatible, openrouter."
    )
