"""Translate validated catalog tools into model tool schemas and requests.

Tool definitions and results are untrusted model input. Every proposed call is
converted to a :class:`ToolInvocationRequest` here and only executed through
``ToolExecutor`` so scope, allowlist, isolation, and approval policy remain
deterministic backend decisions (AGENTS.md §8).
"""

from __future__ import annotations

import re
from typing import Any

from apps.gitstore.catalog import LoadedArtifact

from runtime.providers.base import ToolCall
from runtime.tools.executor import ToolInvocationRequest

_SAFE_NAME_CHARS = re.compile(r"[^A-Za-z0-9_-]")
_CLI_ARGUMENTS = {"targets", "args"}
_MCP_ARGUMENTS = {"targets", "mcp_tool_name", "mcp_arguments"}


class ToolCallInputError(Exception):
    """Raised when a model tool call is unknown or malformed."""


def model_tool_name(tool_id: str) -> str:
    """Return a provider-safe function name for a catalog tool ID."""
    normalized = _SAFE_NAME_CHARS.sub("__", (tool_id or "").strip()).strip("_")
    return (normalized or "tool")[:64]


def _parameters_for_tool(spec: dict[str, Any]) -> dict[str, Any]:
    execution = spec.get("execution", {})
    kind = spec.get("kind")
    if kind in ("mcp_stdio", "mcp_http"):
        arguments_schema = execution.get("arguments_schema") or {"type": "object"}
        return {
            "type": "object",
            "properties": {
                "mcp_tool_name": {
                    "type": "string",
                    "enum": list(execution.get("allowed_mcp_tools", [])),
                    "description": "Allowlisted MCP sub-tool to invoke.",
                },
                "mcp_arguments": {
                    **arguments_schema,
                    "description": (
                        "Arguments for the MCP sub-tool. URLs and other scope values "
                        "are validated against engagement scope."
                    ),
                },
                "targets": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional explicit in-scope target URLs.",
                },
            },
            "required": ["mcp_tool_name", "mcp_arguments"],
            "additionalProperties": False,
        }

    allowed_args = execution.get("allowed_args", [])
    if allowed_args:
        flag_summary = ", ".join(
            f"{entry['flag']}"
            + (
                f" ({entry['value'].get('type', 'string')}: "
                f"{entry['value'].get('minimum', '')}..{entry['value'].get('maximum', '')})"
                if entry.get("value")
                else ""
            )
            for entry in allowed_args
        )
        args_description = f"Optional allowlisted CLI flags and values: {flag_summary}."
    else:
        args_description = "Optional allowlisted CLI flags and values (none permitted)."
    requires_targets = bool(spec.get("requires_scope_check"))
    schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "targets": {
                "type": "array",
                "items": {"type": "string"},
                "description": "Explicit in-scope target URLs or hostnames to probe.",
            },
            "args": {
                "type": "array",
                "items": {"type": "string"},
                "description": args_description,
            },
        },
        "required": ["targets"] if requires_targets else [],
        "additionalProperties": False,
    }
    if requires_targets:
        schema["properties"]["targets"]["minItems"] = 1
    return schema


def build_tool_definitions(
    allowed_tool_ids: list[str],
    tools: dict[str, LoadedArtifact],
) -> tuple[list[dict[str, Any]], dict[str, str]]:
    """Build provider-neutral function definitions and model->catalog name map."""
    definitions: list[dict[str, Any]] = []
    name_map: dict[str, str] = {}
    used_names: set[str] = set()
    for tool_id in allowed_tool_ids or []:
        artifact = tools.get(tool_id)
        if artifact is None:
            continue
        base_name = model_tool_name(tool_id)
        model_name = base_name
        suffix = 2
        while model_name in used_names:
            tail = f"__{suffix}"
            model_name = f"{base_name[: 64 - len(tail)]}{tail}"
            suffix += 1
        used_names.add(model_name)
        name_map[model_name] = tool_id
        spec = artifact.data
        approval_note = (
            " Requires explicit human approval before execution."
            if spec.get("requires_approval")
            else ""
        )
        scope_note = (
            " Targets are validated against engagement scope before execution."
            if spec.get("requires_scope_check")
            else ""
        )
        definitions.append(
            {
                "name": model_name,
                "description": (
                    f"{spec.get('description', '').strip()}{scope_note}{approval_note}"
                ).strip(),
                "parameters": _parameters_for_tool(spec),
            }
        )
    return definitions, name_map


def _string_list(value: Any, field: str) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list) or any(not isinstance(item, str) for item in value):
        raise ToolCallInputError(f"'{field}' must be an array of strings.")
    return list(value)


def build_tool_invocation_request(
    call: ToolCall,
    *,
    name_map: dict[str, str],
    tools: dict[str, LoadedArtifact],
    task_id,
    agent_run_id,
    approval_request_id: str | None = None,
) -> ToolInvocationRequest:
    """Validate the model's argument envelope and map it to a catalog request.

    This does not enforce scope, engagement allowlist, argument limits, or
    approvals; ``ToolExecutor`` remains the authoritative enforcement point.
    """
    tool_id = name_map.get(call.name)
    if tool_id is None or tool_id not in tools:
        raise ToolCallInputError(f"Unknown tool '{call.name}' is not available.")
    arguments = call.arguments
    if not isinstance(arguments, dict):
        raise ToolCallInputError("Tool arguments must be a JSON object.")

    spec = tools[tool_id].data
    kind = spec.get("kind")
    allowed_keys = _MCP_ARGUMENTS if kind in ("mcp_stdio", "mcp_http") else _CLI_ARGUMENTS
    unknown = set(arguments) - allowed_keys
    if unknown:
        raise ToolCallInputError(
            f"Unsupported argument keys for '{tool_id}': {sorted(unknown)}."
        )

    targets = _string_list(arguments.get("targets"), "targets")
    if kind in ("mcp_stdio", "mcp_http"):
        mcp_tool_name = arguments.get("mcp_tool_name")
        if not isinstance(mcp_tool_name, str) or not mcp_tool_name.strip():
            raise ToolCallInputError("'mcp_tool_name' must be a non-empty string.")
        mcp_arguments = arguments.get("mcp_arguments")
        if not isinstance(mcp_arguments, dict):
            raise ToolCallInputError("'mcp_arguments' must be a JSON object.")
        return ToolInvocationRequest(
            tool_id=tool_id,
            targets=targets,
            mcp_tool_name=mcp_tool_name,
            mcp_arguments=mcp_arguments,
            approval_request_id=approval_request_id,
            task_id=task_id,
            agent_run_id=agent_run_id,
        )

    args = _string_list(arguments.get("args"), "args")
    return ToolInvocationRequest(
        tool_id=tool_id,
        targets=targets,
        args=args,
        approval_request_id=approval_request_id,
        task_id=task_id,
        agent_run_id=agent_run_id,
    )
