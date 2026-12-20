"""Redaction helpers for persisted events and audit records (AGENTS.md §7.3, §9)."""

import re

REDACTED = "[REDACTED]"

_SENSITIVE_KEY_FRAGMENTS = (
    "password",
    "passwd",
    "secret",
    "token",
    "authorization",
    "cookie",
    "api_key",
    "apikey",
    "credential",
    "session",
    "csrf",
    "private_key",
)

_BEARER_RE = re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]+")
_SECRET_VALUE_RE = re.compile(
    r"(?i)\b(password|passwd|secret|token|api[_-]?key|authorization|cookie|session)"
    r"\s*[:=]\s*[^\s,;]+"
)


def _is_sensitive_key(key: object) -> bool:
    normalized = str(key).lower().replace("-", "_")
    return any(fragment in normalized for fragment in _SENSITIVE_KEY_FRAGMENTS)


def _is_token_metric(key: object, value: object) -> bool:
    normalized = str(key).lower().replace("-", "_")
    return (
        normalized.endswith(("_tokens", "_token_count"))
        and isinstance(value, (int, float))
        and not isinstance(value, bool)
    )


def sanitize_text(value: str, *, max_length: int | None = None) -> str:
    cleaned = _BEARER_RE.sub(lambda match: f"{match.group(1)} {REDACTED}", value)
    cleaned = _SECRET_VALUE_RE.sub(
        lambda match: f"{match.group(1)}={REDACTED}", cleaned
    )
    if max_length is not None and len(cleaned) > max_length:
        return f"{cleaned[: max(0, max_length - 1)]}…"
    return cleaned


def sanitize_data(value, *, _depth: int = 0):
    """Recursively redact sensitive values while preserving JSON-safe structure."""
    if _depth > 12:
        return REDACTED
    if isinstance(value, dict):
        return {
            str(key): (
                REDACTED
                if _is_sensitive_key(key) and not _is_token_metric(key, item)
                else sanitize_data(item, _depth=_depth + 1)
            )
            for key, item in value.items()
        }
    if isinstance(value, (list, tuple, set)):
        return [sanitize_data(item, _depth=_depth + 1) for item in value]
    if isinstance(value, str):
        return sanitize_text(value)
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return sanitize_text(str(value))
