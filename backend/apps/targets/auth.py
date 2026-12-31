"""Canonical endpoint authentication-context normalization (#86)."""

from __future__ import annotations

ANONYMOUS_AUTH_CONTEXT = "anonymous"

# Representations that mean "no authenticated session". Distinct authenticated
# contexts (for example ``authenticated:user``) remain separate identities.
ANONYMOUS_AUTH_ALIASES = frozenset(
    {
        "",
        "anonymous",
        "unauthenticated",
        "anon",
        "none",
        "unknown",
    }
)


def normalize_auth_context(value: str | None) -> str:
    """Return the canonical auth context used for endpoint identity and display."""
    normalized = (value or "").strip().lower()
    if normalized in ANONYMOUS_AUTH_ALIASES:
        return ANONYMOUS_AUTH_CONTEXT
    return normalized


def legacy_auth_context_aliases(value: str | None) -> tuple[str, ...]:
    """Return legacy raw values that canonicalize to the same auth context.

    Used for backward-compatible lookups of endpoints persisted before #86
    canonicalized anonymous/unauthenticated aliases.
    """
    canonical = normalize_auth_context(value)
    if canonical != ANONYMOUS_AUTH_CONTEXT:
        return (canonical,)
    return tuple(sorted(ANONYMOUS_AUTH_ALIASES))
