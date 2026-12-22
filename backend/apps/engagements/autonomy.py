"""Helpers for deterministic engagement autonomy gate evaluation (#46)."""

from .models import default_autonomy_policy


def autonomy_policy(engagement) -> dict:
    """Return the effective policy, filling missing keys with safe defaults."""
    policy = default_autonomy_policy()
    configured = getattr(engagement, "autonomy_policy", None)
    if isinstance(configured, dict):
        policy.update(configured)
    return policy


def gate_enabled(engagement, key: str) -> bool:
    return bool(autonomy_policy(engagement).get(key))


def approval_required_tool(engagement, tool_id: str) -> bool:
    policy = autonomy_policy(engagement)
    # SUPERVISED is the explicit opt-out from autonomous tool execution.
    if policy.get("mode") == "SUPERVISED":
        return True
    if not policy.get("require_intrusive_action_approval", True):
        return False
    configured = policy.get("approval_required_tools") or []
    return isinstance(configured, list) and tool_id in configured
