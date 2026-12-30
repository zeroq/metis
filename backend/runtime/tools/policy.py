"""Deterministic execution policy resolution and argument validation.

Model-proposed tool calls are untrusted input. Every limit and argument is
checked here before anything is executed (AGENTS.md §8.3, §8.5).
"""

import re
from dataclasses import dataclass
from typing import Any

from apps.engagements.execution_policy import (
    DEFAULT_EXECUTION_POLICY,
    POLICY_KEYS,
    TRUSTED_KINDS,
    active_blackout_window,
    validate_blackout_windows,
)

from .exceptions import ToolPolicyViolation

# Keys accepted in Engagement.execution_policy. Unknown keys are rejected so a
# typo can never silently weaken a limit.
_ALLOWED_POLICY_KEYS = set(POLICY_KEYS)
_DEFAULT_LIMITS = dict(DEFAULT_EXECUTION_POLICY)

_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")


@dataclass(frozen=True)
class ExecutionLimits:
    """Effective limits for a single invocation (tool limits capped by policy)."""

    allowed_kinds: tuple[str, ...]
    timeout_seconds: int
    max_output_bytes: int
    max_arguments: int
    max_targets: int
    max_memory_mb: int
    max_cpus: float
    require_isolation: bool
    max_requests_per_second_per_target: int = 0
    max_requests_per_minute_per_target: int = 0
    min_target_interval_ms: int = 0
    max_concurrent_tool_calls_per_target: int = 0
    max_concurrent_agent_runs_per_target: int = 0
    blackout_windows: tuple[dict, ...] = ()


def _require_float(policy: dict, key: str, minimum: float, maximum: float) -> float:
    value = policy[key]
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ToolPolicyViolation(f"Execution policy '{key}' must be a number.")
    value = float(value)
    if not minimum <= value <= maximum:
        raise ToolPolicyViolation(
            f"Execution policy '{key}' must be between {minimum} and {maximum}."
        )
    return value


def _require_int(policy: dict, key: str, minimum: int, maximum: int) -> int:
    value = policy[key]
    if isinstance(value, bool) or not isinstance(value, int):
        raise ToolPolicyViolation(f"Execution policy '{key}' must be an integer.")
    if not minimum <= value <= maximum:
        raise ToolPolicyViolation(
            f"Execution policy '{key}' must be between {minimum} and {maximum}."
        )
    return value


def _merged_policy(engagement) -> tuple[dict, tuple[str, ...], bool, tuple[dict, ...]]:
    raw_policy = engagement.execution_policy or {}
    if not isinstance(raw_policy, dict):
        raise ToolPolicyViolation("Execution policy must be a JSON object.")

    unknown = set(raw_policy) - _ALLOWED_POLICY_KEYS
    if unknown:
        raise ToolPolicyViolation(
            f"Unknown execution policy keys: {sorted(unknown)}."
        )

    policy = {**_DEFAULT_LIMITS, **raw_policy}

    allowed_kinds = policy["allowed_kinds"]
    if (
        not isinstance(allowed_kinds, list)
        or not allowed_kinds
        or any(kind not in TRUSTED_KINDS for kind in allowed_kinds)
    ):
        raise ToolPolicyViolation(
            f"'allowed_kinds' must be a non-empty subset of {list(TRUSTED_KINDS)}."
        )

    require_isolation = policy["require_isolation"]
    if not isinstance(require_isolation, bool):
        raise ToolPolicyViolation("'require_isolation' must be a boolean.")

    try:
        blackout_windows = tuple(
            validate_blackout_windows(policy.get("blackout_windows") or [])
        )
    except ValueError as exc:
        raise ToolPolicyViolation(f"Invalid execution policy: {exc}") from exc

    return policy, tuple(allowed_kinds), require_isolation, blackout_windows


def _limits_from_policy(
    policy: dict,
    *,
    allowed_kinds: tuple[str, ...],
    require_isolation: bool,
    blackout_windows: tuple[dict, ...],
    timeout_seconds: int,
    max_output_bytes: int,
) -> ExecutionLimits:
    return ExecutionLimits(
        allowed_kinds=allowed_kinds,
        timeout_seconds=min(
            timeout_seconds, _require_int(policy, "max_timeout_seconds", 1, 3600)
        ),
        max_output_bytes=min(
            max_output_bytes,
            _require_int(policy, "max_output_bytes", 1024, 10_485_760),
        ),
        max_arguments=_require_int(policy, "max_arguments", 0, 100),
        max_targets=_require_int(policy, "max_targets", 1, 500),
        max_memory_mb=_require_int(policy, "max_memory_mb", 64, 65_536),
        max_cpus=_require_float(policy, "max_cpus", 0.1, 64.0),
        require_isolation=require_isolation,
        max_requests_per_second_per_target=_require_int(
            policy, "max_requests_per_second_per_target", 0, 6000
        ),
        max_requests_per_minute_per_target=_require_int(
            policy, "max_requests_per_minute_per_target", 0, 6000
        ),
        min_target_interval_ms=_require_int(
            policy, "min_target_interval_ms", 0, 600000
        ),
        max_concurrent_tool_calls_per_target=_require_int(
            policy, "max_concurrent_tool_calls_per_target", 0, 100
        ),
        max_concurrent_agent_runs_per_target=_require_int(
            policy, "max_concurrent_agent_runs_per_target", 0, 100
        ),
        blackout_windows=blackout_windows,
    )


def resolve_execution_limits(
    engagement,
    tool_spec: dict,
    *,
    global_require_isolation: bool = False,
) -> ExecutionLimits:
    """Merge engagement policy with tool limits, capping at the stricter value.

    Invalid policy configuration fails closed rather than falling back to
    permissive defaults.
    """
    policy, allowed_kinds, require_isolation, blackout_windows = _merged_policy(
        engagement
    )
    kind = tool_spec["kind"]
    if kind not in allowed_kinds:
        raise ToolPolicyViolation(
            f"Transport '{kind}' is disabled by the engagement execution policy."
        )
    execution_cfg = tool_spec["execution"]
    return _limits_from_policy(
        policy,
        allowed_kinds=allowed_kinds,
        require_isolation=require_isolation or global_require_isolation,
        blackout_windows=blackout_windows,
        timeout_seconds=execution_cfg["timeout_seconds"],
        max_output_bytes=execution_cfg["max_output_bytes"],
    )


def resolve_replay_limits(
    engagement,
    *,
    timeout_seconds: int = 30,
    max_output_bytes: int = 1_048_576,
) -> ExecutionLimits:
    """Resolve engagement throttling/blackout limits for explicit HTTP replay.

    Replay is not a catalog tool transport, so it uses the engagement execution
    policy directly instead of requiring an allowed tool kind. Invalid policy
    still fails closed.
    """
    policy, allowed_kinds, require_isolation, blackout_windows = _merged_policy(
        engagement
    )
    return _limits_from_policy(
        policy,
        allowed_kinds=allowed_kinds,
        require_isolation=require_isolation,
        blackout_windows=blackout_windows,
        timeout_seconds=timeout_seconds,
        max_output_bytes=max_output_bytes,
    )


def enforce_blackout(limits: ExecutionLimits, *, now=None) -> None:
    """Fail closed when an engagement blackout window is active (#53)."""
    window = active_blackout_window(list(limits.blackout_windows), now=now)
    if window is not None:
        raise ToolPolicyViolation(
            "Tool execution is blocked by an active blackout window "
            f"({window['start']}-{window['end']} {window['timezone']})."
        )


def _reject_unsafe_token(value: str, label: str) -> None:
    if not isinstance(value, str) or not value:
        raise ToolPolicyViolation(f"{label} must be a non-empty string.")
    if _CONTROL_CHARS.search(value):
        raise ToolPolicyViolation(f"{label} contains control characters.")
    if len(value) > 2048:
        raise ToolPolicyViolation(f"{label} exceeds the maximum length of 2048 characters.")


def _validate_allowed_value(value: str, spec: dict, flag: str) -> None:
    _reject_unsafe_token(value, f"Value for '{flag}'")
    value_type = spec.get("type", "string")

    if value_type == "integer":
        try:
            parsed = int(value)
        except ValueError as exc:
            raise ToolPolicyViolation(f"Value for '{flag}' must be an integer.") from exc
        if "minimum" in spec and parsed < int(spec["minimum"]):
            raise ToolPolicyViolation(f"Value for '{flag}' is below the allowed minimum.")
        if "maximum" in spec and parsed > int(spec["maximum"]):
            raise ToolPolicyViolation(f"Value for '{flag}' is above the allowed maximum.")
        return

    pattern = spec.get("pattern")
    if pattern and not re.fullmatch(pattern, value):
        raise ToolPolicyViolation(f"Value for '{flag}' does not match the allowed pattern.")


def validate_cli_args(
    args: list[str],
    allowed_args: list[dict] | None,
    *,
    max_arguments: int,
) -> None:
    """Validate model-supplied CLI flags against the manifest allowlist.

    Positional arguments are never accepted from the model: targets are added
    separately by the executor after scope validation.
    """
    if len(args) > max_arguments:
        raise ToolPolicyViolation(
            f"Too many tool arguments ({len(args)} > {max_arguments})."
        )
    if not args:
        return

    specs = {entry["flag"]: entry for entry in (allowed_args or [])}
    index = 0
    while index < len(args):
        token = args[index]
        _reject_unsafe_token(token, "Tool argument")
        if token.startswith("-"):
            spec = specs.get(token)
            if spec is None:
                raise ToolPolicyViolation(f"Argument flag '{token}' is not allowed for this tool.")
            value_spec = spec.get("value")
            if value_spec is None:
                index += 1
                continue
            if index + 1 >= len(args):
                raise ToolPolicyViolation(f"Argument '{token}' requires a value.")
            _validate_allowed_value(args[index + 1], value_spec, token)
            index += 2
            continue

        raise ToolPolicyViolation(
            f"Positional argument '{token}' is not allowed; targets must be supplied separately."
        )


def extract_scope_values(payload: Any, path: str) -> list[str]:
    """Return string values at a dotted or JSON-pointer path.

    Supports list traversal by applying the remaining path to each item, and
    flattened list-of-strings values.
    """
    if path.startswith("/"):
        parts = [part.replace("~1", "/").replace("~0", "~") for part in path.split("/")[1:]]
    else:
        parts = [part for part in path.split(".") if part]

    current: Any = payload
    for part in parts:
        if isinstance(current, dict) and part in current:
            current = current[part]
        elif isinstance(current, list) and part.isdigit() and int(part) < len(current):
            current = current[int(part)]
        else:
            raise ToolPolicyViolation(f"Scope argument path '{path}' is missing from arguments.")

    if isinstance(current, str):
        return [current]
    if isinstance(current, list) and all(isinstance(item, str) for item in current):
        return list(current)
    raise ToolPolicyViolation(
        f"Scope argument path '{path}' must resolve to a string or list of strings."
    )


def validate_mcp_arguments(arguments: dict, schema: dict | None) -> None:
    """Validate MCP arguments with the manifest-provided JSON Schema."""
    if not isinstance(arguments, dict):
        raise ToolPolicyViolation("MCP arguments must be a JSON object.")
    if schema is None:
        raise ToolPolicyViolation("MCP tool manifests must declare an arguments_schema.")

    from jsonschema import Draft202012Validator, SchemaError, ValidationError

    try:
        Draft202012Validator.check_schema(schema)
        Draft202012Validator(schema).validate(arguments)
    except SchemaError as exc:
        raise ToolPolicyViolation(
            f"MCP arguments_schema in the tool manifest is invalid: {exc.message}"
        ) from exc
    except ValidationError as exc:
        raise ToolPolicyViolation(f"MCP arguments failed validation: {exc.message}") from exc
