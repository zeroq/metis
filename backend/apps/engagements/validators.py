"""Validation helpers for engagement scope and execution policy input."""

import ipaddress
import re
from urllib.parse import urlparse

from rest_framework.exceptions import ValidationError

from .models import ScopeRule

_DOMAIN_RE = re.compile(
    r"^(\*\.)?[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?"
    r"(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)*$"
)
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")

_POLICY_INT_RANGES = {
    "max_timeout_seconds": (1, 3600),
    "max_output_bytes": (1024, 10_485_760),
    "max_arguments": (0, 100),
    "max_targets": (1, 500),
    "max_memory_mb": (64, 65_536),
}
_ALLOWED_KINDS = {"cli", "mcp_stdio", "mcp_http"}
_POLICY_KEYS = {
    "allowed_kinds",
    "max_timeout_seconds",
    "max_output_bytes",
    "max_arguments",
    "max_targets",
    "max_memory_mb",
    "max_cpus",
    "require_isolation",
}

_AUTONOMY_KEYS = {
    "mode",
    "require_activation_approval",
    "require_scope_expansion_approval",
    "require_intrusive_action_approval",
    "approval_required_tools",
    "require_report_release_approval",
    "attention_required_for_questions",
    "approval_ttl_seconds",
    "attention_ttl_seconds",
}
_AUTONOMY_BOOLEAN_KEYS = _AUTONOMY_KEYS - {
    "mode",
    "approval_required_tools",
    "approval_ttl_seconds",
    "attention_ttl_seconds",
}
_AUTONOMY_MODES = {"AUTONOMOUS", "SUPERVISED"}


def validate_scope_pattern(target_kind: str, pattern: str) -> str:
    """Validate and normalize a scope rule pattern for its target kind."""
    if not isinstance(pattern, str) or not pattern.strip():
        raise ValidationError({"pattern": "Pattern must be a non-empty string."})
    clean = pattern.strip()
    if len(clean) > 500:
        raise ValidationError({"pattern": "Pattern exceeds 500 characters."})
    if _CONTROL_RE.search(clean) or any(char.isspace() for char in clean):
        raise ValidationError({"pattern": "Pattern may not contain whitespace or control characters."})

    if target_kind == ScopeRule.TargetKind.DOMAIN:
        if not _DOMAIN_RE.fullmatch(clean):
            raise ValidationError(
                {"pattern": "Domain pattern must be a hostname or '*.example.com' wildcard."}
            )
        return clean.lower()

    if target_kind == ScopeRule.TargetKind.CIDR:
        try:
            ipaddress.ip_network(clean, strict=True)
        except ValueError as exc:
            raise ValidationError(
                {"pattern": "CIDR pattern must be a valid IP address or network (strict)."}
            ) from exc
        return clean

    if target_kind == ScopeRule.TargetKind.URL_PREFIX:
        parsed = urlparse(clean)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise ValidationError(
                {"pattern": "URL prefix must start with http:// or https:// and include a host."}
            )
        return clean

    raise ValidationError({"target_kind": f"Unsupported target kind '{target_kind}'."})


def validate_execution_policy(policy) -> dict:
    """Validate an engagement execution policy object (AGENTS.md §8.3)."""
    if not isinstance(policy, dict):
        raise ValidationError({"execution_policy": "Must be a JSON object."})

    unknown = set(policy) - _POLICY_KEYS
    if unknown:
        raise ValidationError(
            {"execution_policy": f"Unknown policy keys: {sorted(unknown)}."}
        )

    if "allowed_kinds" in policy:
        kinds = policy["allowed_kinds"]
        if (
            not isinstance(kinds, list)
            or not kinds
            or any(kind not in _ALLOWED_KINDS for kind in kinds)
        ):
            raise ValidationError(
                {"execution_policy": f"'allowed_kinds' must be a non-empty subset of {sorted(_ALLOWED_KINDS)}."}
            )

    for key, (minimum, maximum) in _POLICY_INT_RANGES.items():
        if key in policy:
            value = policy[key]
            if isinstance(value, bool) or not isinstance(value, int):
                raise ValidationError({"execution_policy": f"'{key}' must be an integer."})
            if not minimum <= value <= maximum:
                raise ValidationError(
                    {"execution_policy": f"'{key}' must be between {minimum} and {maximum}."}
                )

    if "max_cpus" in policy:
        value = policy["max_cpus"]
        if (
            isinstance(value, bool)
            or not isinstance(value, (int, float))
            or not 0.1 <= float(value) <= 64.0
        ):
            raise ValidationError(
                {"execution_policy": "'max_cpus' must be a number between 0.1 and 64."}
            )

    if "require_isolation" in policy and not isinstance(policy["require_isolation"], bool):
        raise ValidationError({"execution_policy": "'require_isolation' must be a boolean."})

    return policy


def validate_autonomy_policy(policy) -> dict:
    """Validate engagement-level human decision gate configuration (#46)."""
    if not isinstance(policy, dict):
        raise ValidationError({"autonomy_policy": "Must be a JSON object."})

    unknown = set(policy) - _AUTONOMY_KEYS
    if unknown:
        raise ValidationError(
            {"autonomy_policy": f"Unknown policy keys: {sorted(unknown)}."}
        )

    if "mode" in policy and policy["mode"] not in _AUTONOMY_MODES:
        raise ValidationError(
            {
                "autonomy_policy": (
                    f"'mode' must be one of {sorted(_AUTONOMY_MODES)}."
                )
            }
        )

    for key in _AUTONOMY_BOOLEAN_KEYS:
        if key in policy and not isinstance(policy[key], bool):
            raise ValidationError(
                {"autonomy_policy": f"'{key}' must be a boolean."}
            )

    tools = policy.get("approval_required_tools")
    if tools is not None:
        if not isinstance(tools, list) or any(
            not isinstance(item, str) or not item.strip() for item in tools
        ):
            raise ValidationError(
                {
                    "autonomy_policy": (
                        "'approval_required_tools' must be a list of tool IDs."
                    )
                }
            )

    for key, (minimum, maximum) in {
        "approval_ttl_seconds": (60, 604_800),
        "attention_ttl_seconds": (60, 604_800),
    }.items():
        if key in policy:
            value = policy[key]
            if isinstance(value, bool) or not isinstance(value, int):
                raise ValidationError(
                    {"autonomy_policy": f"'{key}' must be an integer."}
                )
            if not minimum <= value <= maximum:
                raise ValidationError(
                    {
                        "autonomy_policy": (
                            f"'{key}' must be between {minimum} and {maximum}."
                        )
                    }
                )
    return policy
