"""Validation helpers for engagement scope and execution policy input."""

import ipaddress
import re
from urllib.parse import urlparse

from rest_framework.exceptions import ValidationError

from .execution_policy import (
    INTEGER_RANGES,
    POLICY_KEYS,
    TRUSTED_KINDS,
    validate_blackout_windows,
)
from .models import ScopeRule

_DOMAIN_RE = re.compile(
    r"^(\*\.)?[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?"
    r"(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)*$"
)
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")

_POLICY_INT_RANGES = INTEGER_RANGES
_ALLOWED_KINDS = set(TRUSTED_KINDS)
_POLICY_KEYS = set(POLICY_KEYS)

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

    if "blackout_windows" in policy:
        try:
            policy = {
                **policy,
                "blackout_windows": validate_blackout_windows(
                    policy["blackout_windows"]
                ),
            }
        except ValueError as exc:
            raise ValidationError(
                {"execution_policy": f"'blackout_windows' is invalid: {exc}"}
            ) from exc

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


_COMPLETION_POLICY_KEYS = {
    "required_categories",
    "require_all_scope_units",
    "require_all_targets_processed",
    "require_endpoint_tests",
    "require_candidate_findings_resolved",
    "require_pocs_settled",
    "require_evidence_review_resolved",
    "require_no_blocking_attention",
    "auto_complete",
    "stall_no_progress_seconds",
    "max_failed_attempts",
}
_COMPLETION_CATEGORIES = {"recon", "web", "api", "validation", "poc"}
_COMPLETION_BOOLEAN_KEYS = _COMPLETION_POLICY_KEYS - {
    "required_categories",
    "stall_no_progress_seconds",
    "max_failed_attempts",
}


def validate_completion_policy(policy) -> dict:
    """Validate policy-configurable assessment completion criteria (#50)."""
    if not isinstance(policy, dict):
        raise ValidationError({"completion_policy": "Must be a JSON object."})
    unknown = set(policy) - _COMPLETION_POLICY_KEYS
    if unknown:
        raise ValidationError(
            {"completion_policy": f"Unknown policy keys: {sorted(unknown)}."}
        )
    if "required_categories" in policy:
        categories = policy["required_categories"]
        if not isinstance(categories, list) or any(
            not isinstance(item, str) for item in categories
        ):
            raise ValidationError(
                {
                    "completion_policy": (
                        "'required_categories' must be a list of categories."
                    )
                }
            )
        normalized = []
        for item in categories:
            category = item.strip().lower()
            if category not in _COMPLETION_CATEGORIES:
                raise ValidationError(
                    {
                        "completion_policy": (
                            f"Unsupported category '{item}'; expected one of "
                            f"{sorted(_COMPLETION_CATEGORIES)}."
                        )
                    }
                )
            if category not in normalized:
                normalized.append(category)
        policy = {**policy, "required_categories": normalized}
    for key in _COMPLETION_BOOLEAN_KEYS:
        if key in policy and not isinstance(policy[key], bool):
            raise ValidationError(
                {"completion_policy": f"'{key}' must be a boolean."}
            )
    if "stall_no_progress_seconds" in policy:
        value = policy["stall_no_progress_seconds"]
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValidationError(
                {"completion_policy": "'stall_no_progress_seconds' must be an integer."}
            )
        if not 60 <= value <= 604_800:
            raise ValidationError(
                {
                    "completion_policy": (
                        "'stall_no_progress_seconds' must be between 60 and 604800."
                    )
                }
            )
    if "max_failed_attempts" in policy:
        value = policy["max_failed_attempts"]
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValidationError(
                {"completion_policy": "'max_failed_attempts' must be an integer."}
            )
        if not 0 <= value <= 10:
            raise ValidationError(
                {
                    "completion_policy": (
                        "'max_failed_attempts' must be between 0 and 10."
                    )
                }
            )
    return policy


_MODEL_POLICY_KEYS = {
    "default_provider",
    "default_model",
    "allowed_providers",
    "role_routes",
    "capability_routes",
    "fallback_routes",
}
_ROUTE_KEYS = {"provider", "model", "required_capabilities", "secret_ref", "priority"}
_CAPABILITY_NAMES = {
    "chat_completions",
    "streaming",
    "tool_calling",
    "structured_output",
    "function_calling",
    "sse_streaming",
}


def _supported_provider_ids() -> set[str]:
    try:
        from runtime.providers.base import ProviderRole

        return {member.value for member in ProviderRole}
    except Exception:  # pragma: no cover - defensive fallback
        return {"openai_compatible", "openrouter", "anthropic", "google", "cohere", "together"}


def _validate_provider(value, field: str, providers: set[str]) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValidationError({"model_policy": f"'{field}' must be a non-empty provider id."})
    clean = value.strip()
    if len(clean) > 80 or clean not in providers:
        raise ValidationError(
            {"model_policy": f"'{field}' must be one of {sorted(providers)}."}
        )
    return clean


def _validate_route(route, field: str, providers: set[str]) -> dict:
    if not isinstance(route, dict):
        raise ValidationError({"model_policy": f"'{field}' must be a JSON object."})
    unknown = set(route) - _ROUTE_KEYS
    if unknown:
        raise ValidationError(
            {"model_policy": f"'{field}' has unknown keys: {sorted(unknown)}."}
        )
    if "provider" not in route:
        raise ValidationError({"model_policy": f"'{field}.provider' is required."})
    clean = {"provider": _validate_provider(route["provider"], f"{field}.provider", providers)}
    model = route.get("model", "")
    if model is not None:
        if not isinstance(model, str) or len(model) > 160:
            raise ValidationError({"model_policy": f"'{field}.model' must be a string."})
        clean["model"] = model.strip()
    required = route.get("required_capabilities", [])
    if not isinstance(required, list) or any(
        not isinstance(item, str) or item not in _CAPABILITY_NAMES for item in required
    ):
        raise ValidationError(
            {
                "model_policy": (
                    f"'{field}.required_capabilities' must be a list of {sorted(_CAPABILITY_NAMES)}."
                )
            }
        )
    clean["required_capabilities"] = list(dict.fromkeys(required))
    secret_ref = route.get("secret_ref", "")
    if secret_ref is not None:
        if not isinstance(secret_ref, str) or len(secret_ref) > 500:
            raise ValidationError({"model_policy": f"'{field}.secret_ref' must be a string."})
        clean["secret_ref"] = secret_ref.strip()
    priority = route.get("priority", 100)
    if isinstance(priority, bool) or not isinstance(priority, int) or not 0 <= priority <= 100000:
        raise ValidationError({"model_policy": f"'{field}.priority' must be an integer."})
    clean["priority"] = priority
    return clean


def validate_model_policy(policy) -> dict:
    """Validate explicit per-engagement model routing/fallback policy (#28)."""
    if not isinstance(policy, dict):
        raise ValidationError({"model_policy": "Must be a JSON object."})
    unknown = set(policy) - _MODEL_POLICY_KEYS
    if unknown:
        raise ValidationError(
            {"model_policy": f"Unknown model_policy keys: {sorted(unknown)}."}
        )
    providers = _supported_provider_ids()
    clean: dict = {}
    if "default_provider" in policy and policy["default_provider"] not in (None, ""):
        clean["default_provider"] = _validate_provider(
            policy["default_provider"], "default_provider", providers
        )
    if "default_model" in policy and policy["default_model"] not in (None, ""):
        if not isinstance(policy["default_model"], str) or len(policy["default_model"]) > 160:
            raise ValidationError({"model_policy": "'default_model' must be a string."})
        clean["default_model"] = policy["default_model"].strip()
    if "allowed_providers" in policy:
        allowed = policy["allowed_providers"]
        if not isinstance(allowed, list):
            raise ValidationError({"model_policy": "'allowed_providers' must be a list."})
        clean["allowed_providers"] = list(
            dict.fromkeys(
                _validate_provider(item, "allowed_providers", providers) for item in allowed
            )
        )
    for key in ("role_routes", "capability_routes"):
        if key in policy:
            routes = policy[key]
            if not isinstance(routes, dict):
                raise ValidationError({"model_policy": f"'{key}' must be an object."})
            clean_routes = {}
            for match_key, route in routes.items():
                if (
                    not isinstance(match_key, str)
                    or not match_key.strip()
                    or len(match_key) > 80
                ):
                    raise ValidationError(
                        {"model_policy": f"'{key}' keys must be short non-empty strings."}
                    )
                clean_routes[match_key.strip()] = _validate_route(
                    route, f"{key}.{match_key}", providers
                )
            clean[key] = clean_routes
    if "fallback_routes" in policy:
        fallbacks = policy["fallback_routes"]
        if not isinstance(fallbacks, list):
            raise ValidationError({"model_policy": "'fallback_routes' must be a list."})
        clean["fallback_routes"] = [
            _validate_route(route, f"fallback_routes[{index}]", providers)
            for index, route in enumerate(fallbacks)
        ]
    return clean


_EVIDENCE_POLICY_KEYS = {
    "scan_on_capture",
    "require_redaction_by_default",
    "purge_requires_approval",
    "retention_days_by_classification",
    "pii_patterns",
    "custom_patterns",
}
_EVIDENCE_CLASSIFICATIONS = {"PUBLIC", "INTERNAL", "SENSITIVE", "RESTRICTED"}
_SUPPORTED_PII_PATTERNS = {"EMAIL", "PHONE", "SSN", "CREDIT_CARD", "IPV4"}
_CUSTOM_PATTERN_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{0,63}$")


def validate_evidence_policy(policy) -> dict:
    """Validate engagement evidence scanning/retention policy (#55)."""
    if not isinstance(policy, dict):
        raise ValidationError({"evidence_policy": "Must be a JSON object."})
    unknown = set(policy) - _EVIDENCE_POLICY_KEYS
    if unknown:
        raise ValidationError(
            {"evidence_policy": f"Unknown policy keys: {sorted(unknown)}."}
        )
    for key in (
        "scan_on_capture",
        "require_redaction_by_default",
        "purge_requires_approval",
    ):
        if key in policy and not isinstance(policy[key], bool):
            raise ValidationError(
                {"evidence_policy": f"'{key}' must be a boolean."}
            )
    retention = policy.get("retention_days_by_classification")
    if retention is not None:
        if not isinstance(retention, dict):
            raise ValidationError(
                {
                    "evidence_policy": (
                        "'retention_days_by_classification' must be an object."
                    )
                }
            )
        clean_retention = {}
        for key, value in retention.items():
            if key not in _EVIDENCE_CLASSIFICATIONS:
                raise ValidationError(
                    {
                        "evidence_policy": (
                            f"Unknown classification in retention policy: {key}."
                        )
                    }
                )
            if isinstance(value, bool) or not isinstance(value, int):
                raise ValidationError(
                    {
                        "evidence_policy": (
                            f"Retention days for {key} must be an integer."
                        )
                    }
                )
            if not 1 <= value <= 3650:
                raise ValidationError(
                    {
                        "evidence_policy": (
                            f"Retention days for {key} must be between 1 and 3650."
                        )
                    }
                )
            clean_retention[key] = value
    pii = policy.get("pii_patterns")
    if pii is not None and (
        not isinstance(pii, list)
        or any(
            not isinstance(item, str) or item not in _SUPPORTED_PII_PATTERNS
            for item in pii
        )
    ):
        raise ValidationError(
            {
                "evidence_policy": (
                    "'pii_patterns' must be a list of supported PII patterns: "
                    f"{sorted(_SUPPORTED_PII_PATTERNS)}."
                )
            }
        )
    custom = policy.get("custom_patterns")
    if custom is not None:
        if not isinstance(custom, list):
            raise ValidationError(
                {"evidence_policy": "'custom_patterns' must be a list."}
            )
        seen_names = set()
        for index, item in enumerate(custom):
            if not isinstance(item, dict):
                raise ValidationError(
                    {
                        "evidence_policy": (
                            f"custom_patterns[{index}] must be an object."
                        )
                    }
                )
            if set(item) - {"name", "pattern", "case_insensitive"}:
                raise ValidationError(
                    {
                        "evidence_policy": (
                            f"custom_patterns[{index}] has unknown keys."
                        )
                    }
                )
            name = item.get("name")
            pattern = item.get("pattern")
            if (
                not isinstance(name, str)
                or not _CUSTOM_PATTERN_NAME_RE.fullmatch(name)
                or name.lower() in seen_names
            ):
                raise ValidationError(
                    {
                        "evidence_policy": (
                            f"custom_patterns[{index}].name must be a unique short identifier."
                        )
                    }
                )
            seen_names.add(name.lower())
            if not isinstance(pattern, str) or not 1 <= len(pattern) <= 200:
                raise ValidationError(
                    {
                        "evidence_policy": (
                            f"custom_patterns[{index}].pattern must be 1-200 characters."
                        )
                    }
                )
            if "case_insensitive" in item and not isinstance(
                item["case_insensitive"], bool
            ):
                raise ValidationError(
                    {
                        "evidence_policy": (
                            f"custom_patterns[{index}].case_insensitive must be a boolean."
                        )
                    }
                )
            try:
                re.compile(pattern)
            except re.error as exc:
                raise ValidationError(
                    {
                        "evidence_policy": (
                            f"custom_patterns[{index}].pattern is invalid: {exc}"
                        )
                    }
                ) from exc
    return policy
