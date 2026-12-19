from types import SimpleNamespace

import pytest
from runtime.tools.exceptions import ToolPolicyViolation
from runtime.tools.policy import (
    extract_scope_values,
    resolve_execution_limits,
    validate_cli_args,
    validate_mcp_arguments,
)


def tool_spec(kind="cli", timeout=120, output=4096):
    return {
        "kind": kind,
        "execution": {"timeout_seconds": timeout, "max_output_bytes": output},
    }


def engagement(policy):
    return SimpleNamespace(execution_policy=policy)


def test_limits_are_capped_by_the_stricter_policy_values():
    limits = resolve_execution_limits(
        engagement({"max_timeout_seconds": 10, "max_output_bytes": 2048}),
        tool_spec(timeout=120, output=4096),
    )
    assert limits.timeout_seconds == 10
    assert limits.max_output_bytes == 2048


def test_unknown_or_invalid_policy_fails_closed():
    with pytest.raises(ToolPolicyViolation, match="Unknown execution policy"):
        resolve_execution_limits(engagement({"typo_limit": 1}), tool_spec())

    with pytest.raises(ToolPolicyViolation, match="allowed_kinds"):
        resolve_execution_limits(engagement({"allowed_kinds": ["shell"]}), tool_spec())

    with pytest.raises(ToolPolicyViolation, match="max_cpus"):
        resolve_execution_limits(engagement({"max_cpus": "two"}), tool_spec())


def test_disabled_transport_and_global_isolation_requirement():
    with pytest.raises(ToolPolicyViolation, match="disabled"):
        resolve_execution_limits(
            engagement({"allowed_kinds": ["mcp_stdio"]}), tool_spec(kind="cli")
        )

    limits = resolve_execution_limits(
        engagement({}), tool_spec(), global_require_isolation=True
    )
    assert limits.require_isolation is True


def test_cli_args_must_match_the_manifest_allowlist():
    allowed = [{"flag": "-rate-limit", "value": {"type": "integer", "minimum": 1, "maximum": 150}}]

    validate_cli_args(["-rate-limit", "100"], allowed, max_arguments=5)

    with pytest.raises(ToolPolicyViolation, match="not allowed"):
        validate_cli_args(["--output=/tmp/pwn"], allowed, max_arguments=5)

    with pytest.raises(ToolPolicyViolation, match="above the allowed maximum"):
        validate_cli_args(["-rate-limit", "999"], allowed, max_arguments=5)

    with pytest.raises(ToolPolicyViolation, match="requires a value"):
        validate_cli_args(["-rate-limit"], allowed, max_arguments=5)

    with pytest.raises(ToolPolicyViolation, match="Positional argument"):
        validate_cli_args(["inscope.example.local"], allowed, max_arguments=5)

    with pytest.raises(ToolPolicyViolation, match="Too many"):
        validate_cli_args(["-rate-limit", "1"], allowed, max_arguments=1)

    with pytest.raises(ToolPolicyViolation, match="control characters"):
        validate_cli_args(["-rate-limit", "1\n2"], allowed, max_arguments=5)


def test_scope_values_are_extracted_from_declared_paths():
    assert extract_scope_values({"url": "https://a.local"}, "url") == ["https://a.local"]
    assert extract_scope_values({"opts": {"urls": ["a.local", "b.local"]}}, "opts.urls") == [
        "a.local",
        "b.local",
    ]
    assert extract_scope_values({"items": [{"url": "https://c.local"}]}, "/items/0/url") == [
        "https://c.local"
    ]

    with pytest.raises(ToolPolicyViolation, match="missing"):
        extract_scope_values({"url": "https://a.local"}, "fetch.target")
    with pytest.raises(ToolPolicyViolation, match="must resolve"):
        extract_scope_values({"url": 42}, "url")


def test_mcp_arguments_are_schema_validated():
    schema = {
        "type": "object",
        "required": ["url"],
        "additionalProperties": False,
        "properties": {"url": {"type": "string", "pattern": "^https?://"}},
    }
    validate_mcp_arguments({"url": "https://a.local"}, schema)

    with pytest.raises(ToolPolicyViolation, match="failed validation"):
        validate_mcp_arguments({"url": "file:///etc/passwd"}, schema)
    with pytest.raises(ToolPolicyViolation, match="failed validation"):
        validate_mcp_arguments({"url": "https://a.local", "approved": True}, schema)
    with pytest.raises(ToolPolicyViolation, match="must declare"):
        validate_mcp_arguments({}, None)
