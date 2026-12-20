"""Secret resolution for model provider credentials.

Provides a default environment-variable resolver and a protocol for
secret-manager integrations (AWS Secrets Manager, GCP Secret Manager,
HashiCorp Vault, etc.).

**Never store or log secret values.** The resolver returns plain strings
only to the calling code; all error paths and ``repr`` omit the value.
"""

from __future__ import annotations

import abc
from typing import Protocol, runtime_checkable

from .base import mask_secret, resolve_secret


@runtime_checkable
class SecretManager(Protocol):
    """Protocol for a secret-manager backend."""

    @abc.abstractmethod
    def resolve(self, name: str) -> str | None:
        """Resolve a secret by name, returning ``None`` when unavailable."""
        ...  # pragma: no cover


_secret_managers: dict[str, SecretManager] = {}


def register_secret_manager(provider_id: str, manager: SecretManager) -> None:
    """Register a secret manager for a provider ID (e.g. ``openai_compatible``)."""
    _secret_managers[provider_id] = manager


def clear_secret_managers() -> None:
    """Remove all registered secret managers (primarily for tests)."""
    _secret_managers.clear()


def resolve_provider_secret(
    provider_id: str,
    name: str,
    env_aliases: list[str] | None = None,
) -> str | None:
    """Resolve a secret via a registered manager, falling back to env vars."""
    manager = _secret_managers.get(provider_id)
    if manager is not None:
        return manager.resolve(name)
    return resolve_secret(name, env_aliases)


__all__ = [
    "SecretManager",
    "clear_secret_managers",
    "mask_secret",
    "register_secret_manager",
    "resolve_provider_secret",
    "resolve_secret",
]
