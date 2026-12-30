"""Deterministic per-target throttling and concurrency admission (#53/#57)."""

from datetime import timedelta

from apps.executions.models import ToolInvocation
from django.db import transaction
from django.utils import timezone

from .exceptions import ToolPolicyViolation
from .network_policy import extract_target_host


def request_hosts(targets) -> set[str]:
    hosts: set[str] = set()
    for target in targets or []:
        if not isinstance(target, str):
            continue
        host = extract_target_host(target)
        if host:
            hosts.add(host)
    return hosts


def enforce_target_throttle(
    engagement,
    targets,
    limits,
    invocation: ToolInvocation | None = None,
) -> None:
    """Deterministic per-target throttling backed by durable audit rows.

    A safe rejection prevents autonomous retry storms from overloading a
    target when policy limits are configured (#53/#57). Zero disables the
    corresponding check. Model-supplied rate flags cannot override this.
    """
    max_per_second = limits.max_requests_per_second_per_target
    max_per_minute = limits.max_requests_per_minute_per_target
    min_interval_ms = limits.min_target_interval_ms
    if max_per_second <= 0 and max_per_minute <= 0 and min_interval_ms <= 0:
        return
    hosts = request_hosts(targets)
    if not hosts:
        return
    now = timezone.now()
    second_start = now - timedelta(seconds=1) if max_per_second > 0 else None
    window_start = now - timedelta(seconds=60) if max_per_minute > 0 else None
    lookback_seconds = max(
        1.0,
        60.0 if max_per_minute > 0 else 0.0,
        min_interval_ms / 1000.0 if min_interval_ms > 0 else 0.0,
    )
    recent = (
        ToolInvocation.objects.filter(
            engagement=engagement,
            started_at__gte=now - timedelta(seconds=lookback_seconds),
            admitted_at__isnull=False,
        )
        .exclude(status=ToolInvocation.Status.BLOCKED)
    )
    if invocation is not None:
        recent = recent.exclude(pk=invocation.pk)
    items = list(recent.order_by("-started_at")[:500])
    for host in sorted(hosts):
        matching = [
            item for item in items if host in request_hosts(item.targets)
        ]
        if max_per_second > 0:
            in_second = [
                item
                for item in matching
                if item.started_at >= second_start
            ]
            if len(in_second) >= max_per_second:
                raise ToolPolicyViolation(
                    f"Per-target rate limit exceeded for '{host}': "
                    f"{len(in_second)} call(s) in the last second "
                    f"(policy max {max_per_second})."
                )
        if max_per_minute > 0:
            in_window = [
                item
                for item in matching
                if item.started_at >= window_start
            ]
            if len(in_window) >= max_per_minute:
                raise ToolPolicyViolation(
                    f"Per-target rate limit exceeded for '{host}': "
                    f"{len(in_window)} call(s) in the last minute "
                    f"(policy max {max_per_minute})."
                )
        if min_interval_ms > 0 and matching:
            elapsed = (now - matching[0].started_at).total_seconds() * 1000
            if elapsed < min_interval_ms:
                raise ToolPolicyViolation(
                    f"Per-target minimum interval not met for '{host}': "
                    f"wait {int(min_interval_ms - max(0, elapsed))}ms."
                )


def admit_target_concurrency(
    engagement,
    targets,
    limits,
    invocation: ToolInvocation | None,
) -> None:
    """Admit an invocation under the per-target concurrency lease (#53).

    ``transaction.atomic`` uses the configured SQLite IMMEDIATE transaction
    mode, serializing admission across worker threads/processes. Only
    admitted, unfinished rows count toward the limit, so blocked attempts
    never consume a slot.
    """
    limit = limits.max_concurrent_tool_calls_per_target
    hosts = request_hosts(targets)
    with transaction.atomic():
        now = timezone.now()
        if limit > 0 and hosts:
            stale_cutoff = now - timedelta(
                seconds=max(300, int(limits.timeout_seconds) + 60)
            )
            active = ToolInvocation.objects.filter(
                engagement=engagement,
                status=ToolInvocation.Status.RUNNING,
                admitted_at__isnull=False,
                finished_at__isnull=True,
                admitted_at__gte=stale_cutoff,
            )
            if invocation is not None:
                active = active.exclude(pk=invocation.pk)
            for item in active.order_by("admitted_at")[:500]:
                overlap = hosts & request_hosts(item.targets)
                if overlap:
                    target = min(overlap)
                    raise ToolPolicyViolation(
                        f"Per-target concurrency limit reached for '{target}': "
                        f"policy max {limit} concurrent tool call(s)."
                    )
        if invocation is not None:
            invocation.admitted_at = now
            invocation.save(update_fields=["admitted_at"])
