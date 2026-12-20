"""Provider registry for model adapters.

Reads configuration from environment variables and instantiates the
appropriate concrete provider adapter.

Environment variables read:
  - ``METIS_PROVIDER``         : Provider role identifier (e.g. "openai_compatible").
  - ``OPENAI_API_KEY``        : API key for OpenAI-compatible providers.
  - ``METIS_OPENAI_BASE_URL``  : Base URL for the provider API endpoint.
  - ``METIS_OPENAI_MODEL``     : Default model name.
  - ``METIS_OPENAI_API_KEY_ENV``: Optional override for the API key environment variable name.
"""

import os

from .base import (
    ProviderConfigurationError,
    ProviderRole,
)
from .openai_compatible import (
    OpenAICompatibleProvider,
    _parse_config,
)


def get_provider(provider_id: str | None = None) -> OpenAICompatibleProvider:
    """Get (or create) a provider adapter for the given ``provider_id``.

    The ``provider_id`` is looked up in order:
      1. Explicit ``provider_id`` argument.
      2. ``METIS_PROVIDER`` environment variable.
      3. Fallback to ``"openai_compatible"``.

    The returned adapter is configured from environment variables; if the
    required API key is missing, a ``ProviderConfigurationError`` is raised.

    Args:
        provider_id: Provider role string, e.g. ``ProviderRole.OPENAI_COMPATIBLE``.
                     If ``None``, the ``METIS_PROVIDER`` env var is read.

    Returns:
        An instantiated ``OpenAICompatibleProvider`` configured from env vars.

    Raises:
        ``ProviderConfigurationError``: If the API key cannot be resolved.
    """
    # Determine the provider ID.
    if provider_id is None:
        provider_id = (
            os.environ.get("METIS_DEFAULT_PROVIDER")
            or os.environ.get("METIS_PROVIDER")
            or "openai_compatible"
        )

    # Parse configuration from environment.
    cfg = _parse_config()

    # If the caller asked for a specific provider that isn't openai_compatible,
    # we currently only support openai_compatible; raise a clear error.
    try:
        role = ProviderRole(provider_id)
    except ValueError:
        raise ProviderConfigurationError(
            f"Unknown provider ID: '{provider_id}'. Supported providers: {list(ProviderRole)}."
        )

    # For now, always return an OpenAI-compatible provider; the registry
    # pattern allows future extensions to swap in other adapter types.
    if role != ProviderRole.OPENAI_COMPATIBLE:
        raise ProviderConfigurationError(
            f"Provider '{role}' is not yet supported in the registry. "
            "Only 'openai_compatible' is available."
        )

    # The OpenAICompatibleProvider constructor will raise ProviderConfigurationError
    # if the API key is missing.
    provider = OpenAICompatibleProvider(config=cfg)
    return provider