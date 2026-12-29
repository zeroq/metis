"""Shared execution-policy schema, validation, and blackout evaluation.

The engagement execution policy is enforced centrally in the runtime
``ToolExecutor`` and task-claim path (#53). Keeping the schema and pure
blackout evaluation here lets API validation and runtime enforcement agree
without duplicating timezone/window semantics.
"""

from __future__ import annotations

import copy
import re
from datetime import UTC, datetime, time
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

TRUSTED_KINDS = ("cli", "mcp_stdio", "mcp_http")

DEFAULT_EXECUTION_POLICY: dict[str, Any] = {
    "allowed_kinds": list(TRUSTED_KINDS),
    "max_timeout_seconds": 300,
    "max_output_bytes": 2_097_152,
    "max_arguments": 20,
    "max_targets": 50,
    "max_memory_mb": 1024,
    "max_cpus": 2.0,
    "require_isolation": False,
    "max_requests_per_second_per_target": 0,
    "max_requests_per_minute_per_target": 0,
    "min_target_interval_ms": 0,
    "max_concurrent_tool_calls_per_target": 0,
    "max_concurrent_agent_runs_per_target": 0,
    "blackout_windows": [],
}

POLICY_KEYS = frozenset(DEFAULT_EXECUTION_POLICY)

INTEGER_RANGES: dict[str, tuple[int, int]] = {
    "max_timeout_seconds": (1, 3600),
    "max_output_bytes": (1024, 10_485_760),
    "max_arguments": (0, 100),
    "max_targets": (1, 500),
    "max_memory_mb": (64, 65_536),
    "max_requests_per_second_per_target": (0, 6000),
    "max_requests_per_minute_per_target": (0, 6000),
    "min_target_interval_ms": (0, 600_000),
    "max_concurrent_tool_calls_per_target": (0, 100),
    "max_concurrent_agent_runs_per_target": (0, 100),
}

_TIME_RE = re.compile(r"^(?:[01]\d|2[0-3]):[0-5]\d$")
_DAY_ALIASES = {
    "MON": "MON",
    "MONDAY": "MON",
    "TUE": "TUE",
    "TUESDAY": "TUE",
    "WED": "WED",
    "WEDNESDAY": "WED",
    "THU": "THU",
    "THURSDAY": "THU",
    "FRI": "FRI",
    "FRIDAY": "FRI",
    "SAT": "SAT",
    "SATURDAY": "SAT",
    "SUN": "SUN",
    "SUNDAY": "SUN",
}
_WINDOW_KEYS = frozenset({"start", "end", "timezone", "days"})
_MAX_BLACKOUT_WINDOWS = 50


def default_execution_policy() -> dict[str, Any]:
    """Return a fresh copy of safe execution-policy defaults."""
    return copy.deepcopy(DEFAULT_EXECUTION_POLICY)


def _normalize_day(value: Any) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("Blackout window days must be weekday names like 'MON'.")
    normalized = _DAY_ALIASES.get(value.strip().upper())
    if normalized is None:
        raise ValueError(
            f"Invalid blackout window day '{value}'; use MON through SUN."
        )
    return normalized


def _validate_window(window: Any) -> dict[str, Any]:
    if not isinstance(window, dict):
        raise ValueError("Each blackout window must be a JSON object.")
    unknown = set(window) - _WINDOW_KEYS
    if unknown:
        raise ValueError(f"Unknown blackout window keys: {sorted(unknown)}.")
    start = window.get("start")
    end = window.get("end")
    if not isinstance(start, str) or not _TIME_RE.fullmatch(start):
        raise ValueError("Blackout window 'start' must be HH:MM (24-hour).")
    if not isinstance(end, str) or not _TIME_RE.fullmatch(end):
        raise ValueError("Blackout window 'end' must be HH:MM (24-hour).")
    if start == end:
        raise ValueError("Blackout window start and end must differ.")
    timezone_name = window.get("timezone", "UTC")
    if not isinstance(timezone_name, str) or not timezone_name.strip():
        raise ValueError("Blackout window 'timezone' must be an IANA timezone name.")
    timezone_name = timezone_name.strip()
    if len(timezone_name) > 64:
        raise ValueError("Blackout window 'timezone' is too long.")
    try:
        ZoneInfo(timezone_name)
    except (ZoneInfoNotFoundError, ValueError) as exc:
        raise ValueError(
            f"Unknown blackout window timezone '{timezone_name}'."
        ) from exc
    days = window.get("days", [])
    if days is None:
        days = []
    if not isinstance(days, list):
        raise ValueError("Blackout window 'days' must be a list of weekdays.")
    normalized_days = sorted({_normalize_day(day) for day in days})
    return {
        "start": start,
        "end": end,
        "timezone": timezone_name,
        "days": normalized_days,
    }


def validate_blackout_windows(windows: Any) -> list[dict[str, Any]]:
    """Validate and normalize optional blackout windows.

    A window is a local-time range within an IANA timezone. ``start``/``end``
    use 24-hour ``HH:MM``; an end earlier than start spans midnight. Empty
    ``days`` applies every day, otherwise ``days`` is a subset of MON..SUN.
    """
    if windows is None:
        return []
    if not isinstance(windows, list):
        raise ValueError("'blackout_windows' must be a list.")
    if len(windows) > _MAX_BLACKOUT_WINDOWS:
        raise ValueError(
            f"'blackout_windows' may contain at most {_MAX_BLACKOUT_WINDOWS} windows."
        )
    return [_validate_window(window) for window in windows]


def _parse_clock(value: str) -> time:
    hours, minutes = value.split(":", 1)
    return time(int(hours), int(minutes))


def active_blackout_window(
    windows: list[dict[str, Any]] | None, *, now: datetime | None = None
) -> dict[str, Any] | None:
    """Return the first matching blackout window at ``now`` (UTC aware)."""
    if not windows:
        return None
    if now is None:
        now = datetime.now(UTC)
    elif now.tzinfo is None:
        now = now.replace(tzinfo=UTC)
    for raw_window in windows:
        try:
            window = _validate_window(raw_window)
        except ValueError:
            # Invalid policy fails closed in enforcement; this helper is used
            # with already validated policy and reports no match defensively.
            continue
        local_now = now.astimezone(ZoneInfo(window["timezone"]))
        weekday = local_now.strftime("%a").upper()
        if window["days"] and weekday not in window["days"]:
            continue
        start = _parse_clock(window["start"])
        end = _parse_clock(window["end"])
        current = local_now.time().replace(tzinfo=None)
        if start < end:
            inside = start <= current < end
        else:
            inside = current >= start or current < end
        if inside:
            return window
    return None
