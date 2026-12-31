"""Deterministic endpoint surface classification (#83).

Classification is derived from persisted endpoint identity/provenance and is
shared by recon handoff, assessment coverage, and maintenance commands so that
discovered surfaces are consistently routed to the right specialist.
"""

from __future__ import annotations

from typing import Any

WEB = "web"
API = "api"
VALID_CLASSES = frozenset({WEB, API})
_API_HINTS = ("api", "graphql", "rest", "openapi", "swagger")
_API_PREFIXES = (
    "/api",
    "/rest",
    "/graphql",
    "/openapi",
    "/swagger",
    "/api-docs",
    "/v1",
    "/v2",
    "/v3",
)


def classify_endpoint(
    *,
    path: str = "",
    host: str = "",
    metadata: dict[str, Any] | None = None,
    technology_hints: list[str] | tuple[str, ...] | None = None,
) -> str:
    """Return ``api`` or ``web`` using a narrow, deterministic rule set.

    An explicit valid ``metadata.endpoint_class`` is authoritative for
    compatibility with reviewed/manual records. Otherwise only clear API path
    prefixes/segments, API hostnames, explicit API metadata, and API-related
    technology hints classify an endpoint as API; everything else is web.
    """
    metadata = metadata if isinstance(metadata, dict) else {}
    explicit = str(metadata.get("endpoint_class") or "").strip().lower()
    if explicit in VALID_CLASSES:
        return explicit

    clean_path = (path or "").strip().lower()
    clean_host = (host or "").strip().lower().rstrip(".")
    if (
        clean_path in _API_PREFIXES
        or clean_path.startswith(tuple(f"{prefix}/" for prefix in _API_PREFIXES))
        or any(f"{prefix}/" in clean_path for prefix in _API_PREFIXES)
        or clean_host.startswith(("api.", "rest.", "graphql."))
        or metadata.get("api") is True
    ):
        return API

    hints = technology_hints if isinstance(technology_hints, (list, tuple)) else []
    hint_text = " ".join(
        str(hint).lower() for hint in hints if isinstance(hint, str) and hint.strip()
    )
    if hint_text and any(token in hint_text for token in _API_HINTS):
        return API
    return WEB


def classify_endpoint_model(endpoint) -> str:
    """Classify an ``Endpoint`` model-like object."""
    metadata = endpoint.metadata if isinstance(endpoint.metadata, dict) else {}
    return classify_endpoint(
        path=endpoint.path or "",
        host=endpoint.host or "",
        metadata=metadata,
        technology_hints=endpoint.technology_hints or [],
    )
