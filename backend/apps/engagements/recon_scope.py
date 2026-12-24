"""Deterministic, bounded recon target expansion from approved scope (#56).

Scope rules are human-approved boundaries, not probeable target lists. This
module turns approved ALLOW rules into deduplicated candidates while applying
EXCLUDE rules first, bounding CIDR/wildcard expansion behind an explicit
approval gate, and validating resolved hostname addresses against safety and
scope policy. Network resolution happens outside database transactions.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
import socket

from apps.engagements.audit import record_audit_event
from apps.engagements.models import (
    Engagement,
    EngagementAuditEvent,
    ReconCandidate,
    ScopeRule,
)
from apps.engagements.scope import ScopeValidator
from apps.events.services import record_event
from apps.events.sanitize import sanitize_data, sanitize_text
from apps.approvals import services as approval_services
from apps.approvals.models import ApprovalRequest
from apps.agents.models import OrchestrationDecision
from django.conf import settings
from django.db import transaction
from django.utils import timezone

MAX_RESOLVED_ADDRESSES = 32
_METADATA_IPS = frozenset(
    {
        ipaddress.ip_address("169.254.169.254"),
        ipaddress.ip_address("fd00:ec2::254"),
        ipaddress.ip_address("100.100.100.200"),
    }
)
_DEFAULT_WILDCARD_LABELS = ("www", "api", "app")


class DnsResolutionError(Exception):
    """Raised when a hostname cannot be resolved safely."""


def _setting_int(name: str, default: int, minimum: int = 1) -> int:
    raw = getattr(settings, name, default)
    try:
        value = int(raw)
    except (TypeError, ValueError):
        value = default
    return max(minimum, value)


def cidr_host_limit() -> int:
    return _setting_int("METIS_RECON_CIDR_HOST_LIMIT", 256)


def wildcard_host_limit() -> int:
    return _setting_int("METIS_RECON_WILDCARD_HOST_LIMIT", 25)


def hard_expansion_limit() -> int:
    return _setting_int("METIS_RECON_EXPANSION_ABSOLUTE_LIMIT", 4096)


def wildcard_labels() -> list[str]:
    raw = getattr(settings, "METIS_RECON_WILDCARD_LABELS", _DEFAULT_WILDCARD_LABELS)
    if isinstance(raw, str):
        raw = [part.strip() for part in raw.split(",")]
    labels: list[str] = []
    for item in raw or []:
        if not isinstance(item, str):
            continue
        clean = item.strip().lower().rstrip(".")
        if not clean or not re.fullmatch(r"[a-z0-9]([a-z0-9-]*[a-z0-9])?", clean):
            continue
        if clean not in labels:
            labels.append(clean)
    return labels


def resolve_hostname(host: str) -> list[str]:
    """Resolve a hostname to normalized IP strings using the system resolver.

    Tests/sandboxed deployments can replace this function with a controlled
    resolver. Resolution errors raise DnsResolutionError rather than being
    silently ignored.
    """
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError) as exc:
        raise DnsResolutionError(type(exc).__name__) from exc
    addresses: list[str] = []
    for info in infos:
        sockaddr = info[4] if len(info) > 4 else None
        if not sockaddr:
            continue
        try:
            address = str(ipaddress.ip_address(sockaddr[0]))
        except ValueError:
            continue
        if address not in addresses:
            addresses.append(address)
    if not addresses:
        raise DnsResolutionError("No addresses returned.")
    return addresses


def _plain(value):
    return value.value if hasattr(value, "value") else value


def _candidate_key(kind: str, value: str) -> str:
    return f"{kind}:{value.strip().lower()}"[:200]


def _source_entry(rule: ScopeRule) -> dict:
    return {
        "rule_id": str(rule.id),
        "rule_type": _plain(rule.rule_type),
        "target_kind": _plain(rule.target_kind),
        "pattern": rule.pattern,
    }


def _source_in_sources(sources: list, rule: ScopeRule) -> bool:
    rule_id = str(rule.id)
    return any(
        isinstance(item, dict) and item.get("rule_id") == rule_id
        for item in sources
    )


def _is_ip_literal(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _excluded_ip(engagement: Engagement, ip) -> str | None:
    for rule in engagement.scope_rules.filter(
        rule_type=ScopeRule.RuleType.EXCLUDE, target_kind=ScopeRule.TargetKind.CIDR
    ):
        try:
            network = ipaddress.ip_network(rule.pattern, strict=False)
        except ValueError:
            continue
        if network.version == ip.version and ip in network:
            return f"Resolved address matched EXCLUDE rule {rule.pattern}."
    return None


def _explicit_cidr_allows(engagement: Engagement, ip) -> bool:
    for rule in engagement.scope_rules.filter(
        rule_type=ScopeRule.RuleType.ALLOW, target_kind=ScopeRule.TargetKind.CIDR
    ):
        try:
            network = ipaddress.ip_network(rule.pattern, strict=False)
        except ValueError:
            continue
        if network.version == ip.version and ip in network:
            return True
    return False


def _safety_block_reason(
    engagement: Engagement, ip, *, direct_scope: bool = False
) -> str | None:
    if ip.is_loopback:
        return "loopback address"
    if ip.is_link_local or ip in _METADATA_IPS:
        return "link-local or cloud metadata address"
    if ip.is_multicast:
        return "multicast address"
    if ip.is_unspecified:
        return "unspecified address"
    if (
        ip.is_private
        and not direct_scope
        and not _explicit_cidr_allows(engagement, ip)
    ):
        return "private address not explicitly authorized by CIDR scope"
    return None


def _evaluate_host_descriptor(
    engagement: Engagement, *, value: str, kind: str, source: dict
) -> dict:
    decision = ScopeValidator(engagement).evaluate_target(value)
    if not decision.allowed:
        return {
            "key": _candidate_key(kind, value),
            "kind": kind,
            "value": value,
            "state": ReconCandidate.State.REJECTED,
            "reason": f"Scope validation rejected candidate: {decision.reason}",
            "resolved_addresses": [],
            "sources": [source],
            "metadata": {"scope_reason": decision.reason},
        }

    if kind == ReconCandidate.Kind.URL_PREFIX:
        from urllib.parse import urlparse

        host = (urlparse(value).hostname or "").lower().rstrip(".")
    else:
        host = value.lower().rstrip(".")

    if _is_ip_literal(host):
        ip = ipaddress.ip_address(host)
        excluded = _excluded_ip(engagement, ip)
        if excluded:
            return {
                "key": _candidate_key(kind, value),
                "kind": kind,
                "value": value,
                "state": ReconCandidate.State.REJECTED,
                "reason": excluded,
                "resolved_addresses": [str(ip)],
                "sources": [source],
                "metadata": {},
            }
        blocked = _safety_block_reason(engagement, ip, direct_scope=True)
        if blocked:
            return {
                "key": _candidate_key(kind, value),
                "kind": kind,
                "value": value,
                "state": ReconCandidate.State.REJECTED,
                "reason": f"Target address blocked: {blocked}.",
                "resolved_addresses": [str(ip)],
                "sources": [source],
                "metadata": {"safety_block": blocked},
            }
        return {
            "key": _candidate_key(kind, value),
            "kind": kind,
            "value": value,
            "state": ReconCandidate.State.READY,
            "reason": "",
            "resolved_addresses": [str(ip)],
            "sources": [source],
            "metadata": {"resolution": "ip_literal"},
        }

    try:
        raw_addresses = resolve_hostname(host)
    except DnsResolutionError as exc:
        return {
            "key": _candidate_key(kind, value),
            "kind": kind,
            "value": value,
            "state": ReconCandidate.State.REJECTED,
            "reason": f"DNS resolution failed for {host}: {exc}",
            "resolved_addresses": [],
            "sources": [source],
            "metadata": {"resolution_error": str(exc)[:200]},
        }
    except Exception as exc:  # noqa: BLE001 - resolver failures must not crash expansion
        return {
            "key": _candidate_key(kind, value),
            "kind": kind,
            "value": value,
            "state": ReconCandidate.State.REJECTED,
            "reason": f"DNS resolution failed for {host}: {type(exc).__name__}",
            "resolved_addresses": [],
            "sources": [source],
            "metadata": {"resolution_error": type(exc).__name__},
        }

    normalized: list[str] = []
    for raw in raw_addresses or []:
        try:
            address = str(ipaddress.ip_address(str(raw).strip()))
        except ValueError:
            return {
                "key": _candidate_key(kind, value),
                "kind": kind,
                "value": value,
                "state": ReconCandidate.State.REJECTED,
                "reason": f"DNS resolution returned invalid address for {host}.",
                "resolved_addresses": [],
                "sources": [source],
                "metadata": {"resolution_error": "invalid_address"},
            }
        if address not in normalized:
            normalized.append(address)
    if not normalized:
        return {
            "key": _candidate_key(kind, value),
            "kind": kind,
            "value": value,
            "state": ReconCandidate.State.REJECTED,
            "reason": f"DNS resolution returned no addresses for {host}.",
            "resolved_addresses": [],
            "sources": [source],
            "metadata": {"resolution_error": "empty"},
        }
    if len(normalized) > MAX_RESOLVED_ADDRESSES:
        return {
            "key": _candidate_key(kind, value),
            "kind": kind,
            "value": value,
            "state": ReconCandidate.State.REJECTED,
            "reason": f"DNS resolution returned too many addresses for {host}.",
            "resolved_addresses": normalized[:MAX_RESOLVED_ADDRESSES],
            "sources": [source],
            "metadata": {"resolution_error": "too_many_addresses"},
        }

    for address in normalized:
        ip = ipaddress.ip_address(address)
        excluded = _excluded_ip(engagement, ip)
        if excluded:
            return {
                "key": _candidate_key(kind, value),
                "kind": kind,
                "value": value,
                "state": ReconCandidate.State.REJECTED,
                "reason": f"Resolved address {address} rejected: {excluded}",
                "resolved_addresses": normalized,
                "sources": [source],
                "metadata": {"rejected_address": address},
            }
        blocked = _safety_block_reason(engagement, ip)
        if blocked:
            return {
                "key": _candidate_key(kind, value),
                "kind": kind,
                "value": value,
                "state": ReconCandidate.State.REJECTED,
                "reason": f"Resolved address {address} blocked: {blocked}.",
                "resolved_addresses": normalized,
                "sources": [source],
                "metadata": {"rejected_address": address, "safety_block": blocked},
            }
    return {
        "key": _candidate_key(kind, value),
        "kind": kind,
        "value": value,
        "state": ReconCandidate.State.READY,
        "reason": "",
        "resolved_addresses": normalized,
        "sources": [source],
        "metadata": {"resolution": "dns"},
    }


def _network_host_count(network) -> int:
    max_prefix = network.max_prefixlen
    if network.prefixlen >= max_prefix - 1:
        return network.num_addresses
    # IPv4 networks reserve network + broadcast addresses; IPv6 networks have
    # no broadcast address and only omit the subnet-router anycast address.
    if network.version == 4:
        return max(0, network.num_addresses - 2)
    return max(0, network.num_addresses - 1)


def _iter_network_hosts(network, limit: int):
    return list(network.hosts())[:limit]


def _marker_descriptor(
    *, project_key: str, kind: str, pattern: str, state: str, reason: str,
    source: dict, metadata: dict,
) -> dict:
    return {
        "key": _candidate_key(kind, pattern),
        "kind": kind,
        "value": pattern,
        "state": state,
        "reason": reason,
        "resolved_addresses": [],
        "sources": [source],
        "metadata": metadata,
    }


def _evaluate_cidr(engagement: Engagement, rule: ScopeRule, source: dict) -> list[dict]:
    pattern = str(rule.pattern).strip()
    try:
        network = ipaddress.ip_network(pattern, strict=True)
    except ValueError:
        return [
            _marker_descriptor(
                project_key="",
                kind=ReconCandidate.Kind.CIDR,
                pattern=pattern,
                state=ReconCandidate.State.REJECTED,
                reason="Invalid CIDR scope pattern.",
                source=source,
                metadata={},
            )
        ]
    count = _network_host_count(network)
    limit = cidr_host_limit()
    hard_limit = hard_expansion_limit()
    if count > hard_limit:
        return [
            _marker_descriptor(
                project_key="",
                kind=ReconCandidate.Kind.CIDR,
                pattern=pattern,
                state=ReconCandidate.State.REJECTED,
                reason=(
                    f"CIDR expansion requests {count} hosts, exceeding the "
                    f"absolute limit of {hard_limit}; narrow the approved scope."
                ),
                source=source,
                metadata={"requested_count": count, "hard_limit": hard_limit},
            )
        ]
    if count > limit:
        return [
            _marker_descriptor(
                project_key="",
                kind=ReconCandidate.Kind.CIDR,
                pattern=pattern,
                state=ReconCandidate.State.PENDING_APPROVAL,
                reason=(
                    f"CIDR expansion requests {count} hosts, above the "
                    f"configured limit of {limit}; human approval is required."
                ),
                source=source,
                metadata={
                    "requested_count": count,
                    "limit": limit,
                    "hard_limit": hard_limit,
                },
            )
        ]
    descriptors = []
    for ip in _iter_network_hosts(network, limit):
        value = str(ip)
        decision = ScopeValidator(engagement).evaluate_target(value)
        if not decision.allowed:
            descriptors.append(
                {
                    "key": _candidate_key(ReconCandidate.Kind.IP, value),
                    "kind": ReconCandidate.Kind.IP,
                    "value": value,
                    "state": ReconCandidate.State.REJECTED,
                    "reason": f"Scope validation rejected candidate: {decision.reason}",
                    "resolved_addresses": [value],
                    "sources": [source],
                    "metadata": {"scope_reason": decision.reason},
                }
            )
            continue
        excluded = _excluded_ip(engagement, ip)
        blocked = _excluded_ip(engagement, ip) or _safety_block_reason(engagement, ip)
        if excluded or blocked:
            descriptors.append(
                {
                    "key": _candidate_key(ReconCandidate.Kind.IP, value),
                    "kind": ReconCandidate.Kind.IP,
                    "value": value,
                    "state": ReconCandidate.State.REJECTED,
                    "reason": f"Candidate address blocked: {blocked or excluded}.",
                    "resolved_addresses": [value],
                    "sources": [source],
                    "metadata": {"safety_block": blocked or ""},
                }
            )
            continue
        descriptors.append(
            {
                "key": _candidate_key(ReconCandidate.Kind.IP, value),
                "kind": ReconCandidate.Kind.IP,
                "value": value,
                "state": ReconCandidate.State.READY,
                "reason": "",
                "resolved_addresses": [value],
                "sources": [source],
                "metadata": {"resolution": "cidr_expansion"},
            }
        )
    return descriptors


def _evaluate_wildcard(engagement: Engagement, rule: ScopeRule, source: dict) -> list[dict]:
    pattern = str(rule.pattern).strip().lower()
    labels = wildcard_labels()
    base = pattern.removeprefix("*.")
    hosts = [f"{label}.{base}" for label in labels]
    count = len(hosts)
    limit = wildcard_host_limit()
    hard_limit = hard_expansion_limit()
    if count > hard_limit:
        return [
            _marker_descriptor(
                project_key="",
                kind=ReconCandidate.Kind.WILDCARD,
                pattern=pattern,
                state=ReconCandidate.State.REJECTED,
                reason=(
                    f"Wildcard expansion has {count} configured hosts, exceeding "
                    f"the absolute limit of {hard_limit}."
                ),
                source=source,
                metadata={"requested_count": count, "hard_limit": hard_limit},
            )
        ]
    if count > limit:
        return [
            _marker_descriptor(
                project_key="",
                kind=ReconCandidate.Kind.WILDCARD,
                pattern=pattern,
                state=ReconCandidate.State.PENDING_APPROVAL,
                reason=(
                    f"Wildcard expansion has {count} configured hosts, above the "
                    f"configured limit of {limit}; human approval is required."
                ),
                source=source,
                metadata={
                    "requested_count": count,
                    "limit": limit,
                    "hard_limit": hard_limit,
                },
            )
        ]
    return [
        _evaluate_host_descriptor(
            engagement,
            value=host,
            kind=ReconCandidate.Kind.DOMAIN,
            source=source,
        )
        for host in hosts
    ]


def _evaluate_rule(engagement: Engagement, rule: ScopeRule) -> list[dict]:
    source = _source_entry(rule)
    kind = _plain(rule.target_kind)
    pattern = str(rule.pattern).strip()
    if kind == ScopeRule.TargetKind.CIDR:
        return _evaluate_cidr(engagement, rule, source)
    if kind == ScopeRule.TargetKind.DOMAIN:
        if pattern.lower().startswith("*."):
            return _evaluate_wildcard(engagement, rule, source)
        return [
            _evaluate_host_descriptor(
                engagement,
                value=pattern.lower(),
                kind=ReconCandidate.Kind.DOMAIN,
                source=source,
            )
        ]
    if kind == ScopeRule.TargetKind.URL_PREFIX:
        return [
            _evaluate_host_descriptor(
                engagement,
                value=pattern,
                kind=ReconCandidate.Kind.URL_PREFIX,
                source=source,
            )
        ]
    return []


def _candidate_details(candidate: ReconCandidate) -> dict:
    return {
        "candidate_id": str(candidate.id),
        "key": candidate.key,
        "kind": candidate.kind,
        "value": candidate.value,
        "state": candidate.state,
        "reason": candidate.reason,
        "resolved_addresses": list(candidate.resolved_addresses or []),
        "sources": list(candidate.sources or []),
    }


def _persist_descriptor(
    *,
    engagement: Engagement,
    descriptor: dict,
    actor,
    approval_for_pending: bool = True,
) -> tuple[ReconCandidate, bool]:
    key = descriptor["key"]
    existing = ReconCandidate.objects.filter(engagement=engagement, key=key).first()
    source = (descriptor.get("sources") or [{}])[0]
    if existing is not None:
        sources = list(existing.sources or [])
        changed = False
        for item in descriptor.get("sources") or []:
            if not any(
                isinstance(existing_item, dict)
                and existing_item.get("rule_id") == item.get("rule_id")
                for existing_item in sources
            ):
                sources.append(item)
                changed = True
        if changed:
            existing.sources = sources
            existing.save(update_fields=["sources", "updated_at"])
        return existing, False

    metadata = sanitize_data(descriptor.get("metadata") or {})
    sources = list(descriptor.get("sources") or [])
    candidate = ReconCandidate.objects.create(
        engagement=engagement,
        key=key,
        kind=descriptor["kind"],
        value=descriptor["value"],
        state=descriptor["state"],
        reason=sanitize_text(descriptor.get("reason") or "", max_length=2000),
        resolved_addresses=list(descriptor.get("resolved_addresses") or []),
        sources=sources,
        metadata=metadata if isinstance(metadata, dict) else {},
    )
    reason = candidate.reason
    details = _candidate_details(candidate)

    if candidate.state == ReconCandidate.State.PENDING_APPROVAL:
        if approval_for_pending:
            approval = approval_services.create_recon_expansion_gate(
                engagement=engagement,
                actor=actor,
                target_kind=source.get("target_kind") or candidate.kind,
                pattern=candidate.value,
                requested_count=int(metadata.get("requested_count") or 0),
                limit=int(metadata.get("limit") or 0),
                hard_limit=int(metadata.get("hard_limit") or 0),
                rationale=(
                    f"Scope expansion for {candidate.value} exceeds the configured "
                    "recon candidate threshold and requires explicit human approval "
                    "before any probes are scheduled."
                ),
                expected_impact=(
                    "Schedules bounded reconnaissance tasks for the expanded "
                    f"candidate set (hard limit {metadata.get('hard_limit')})."
                ),
                provenance={
                    "source": "recon_expansion",
                    "candidate_id": str(candidate.id),
                    "candidate_key": candidate.key,
                    "rule_id": source.get("rule_id"),
                    "pattern": candidate.value,
                    "requested_count": metadata.get("requested_count"),
                    "limit": metadata.get("limit"),
                    "hard_limit": metadata.get("hard_limit"),
                },
            )
            candidate.approval = approval
            candidate.save(update_fields=["approval", "updated_at"])
            details["approval_id"] = str(approval.id)
        record_audit_event(
            engagement=engagement,
            actor=actor,
            action=EngagementAuditEvent.Action.RECON_CANDIDATE_GATED,
            target_type="recon_candidate",
            target_id=str(candidate.id),
            summary=f"Recon expansion gated for {candidate.value}.",
            details=details,
            rationale=reason,
        )
        _decision, _ = _record_decision(
            engagement=engagement,
            idempotency_key=_candidate_decision_key(engagement, candidate, "gated"),
            action=OrchestrationDecision.Action.RECON_CANDIDATE_GATED,
            rationale=reason,
            details=details,
            task=None,
        )
        record_event(
            engagement=engagement,
            event_type="recon.candidate.gated",
            actor=actor,
            payload={
                **details,
                "summary": f"Recon expansion gated for {candidate.value}.",
            },
        )
    elif candidate.state == ReconCandidate.State.REJECTED:
        record_audit_event(
            engagement=engagement,
            actor=actor,
            action=EngagementAuditEvent.Action.RECON_CANDIDATE_REJECTED,
            target_type="recon_candidate",
            target_id=str(candidate.id),
            summary=f"Recon candidate rejected: {candidate.value}.",
            details=details,
            rationale=reason,
        )
        _record_decision(
            engagement=engagement,
            idempotency_key=_candidate_decision_key(engagement, candidate, "rejected"),
            action=OrchestrationDecision.Action.RECON_CANDIDATE_REJECTED,
            rationale=reason,
            details=details,
            task=None,
        )
        record_event(
            engagement=engagement,
            event_type="recon.candidate.rejected",
            actor=actor,
            payload={
                **details,
                "summary": f"Recon candidate rejected: {candidate.value}.",
            },
        )
    return candidate, True


def _record_decision(
    *, engagement, idempotency_key, action, rationale, details=None, task=None
):
    decision, created = OrchestrationDecision.objects.get_or_create(
        idempotency_key=idempotency_key,
        defaults={
            "engagement": engagement,
            "action": action,
            "rationale": sanitize_text(rationale, max_length=2000),
            "details": sanitize_data(details or {}),
            "task": task,
        },
    )
    return decision, created


def _candidate_decision_key(engagement, candidate, suffix: str) -> str:
    digest = hashlib.sha256(candidate.key.encode("utf-8")).hexdigest()[:16]
    return f"recon-candidate:{engagement.id}:{digest}:{suffix}"[:200]


def _rule_decision_key(engagement, rule) -> str:
    version = hashlib.sha256(
        f"{_plain(rule.target_kind)}|{rule.pattern}".encode()
    ).hexdigest()[:16]
    return f"recon-expansion:{engagement.id}:{rule.id}:{version}"[:200]


def _persist_rule_evaluation(
    *, engagement: Engagement, rule: ScopeRule, descriptors: list[dict], actor
) -> list[ReconCandidate]:
    created_or_existing: list[ReconCandidate] = []
    with transaction.atomic():
        for descriptor in descriptors:
            candidate, _created = _persist_descriptor(
                engagement=engagement,
                descriptor=descriptor,
                actor=actor,
            )
            created_or_existing.append(candidate)
        counts: dict[str, int] = {}
        for candidate in created_or_existing:
            counts[candidate.state] = counts.get(candidate.state, 0) + 1
        details = {
            "scope_rule_id": str(rule.id),
            "target_kind": _plain(rule.target_kind),
            "pattern": rule.pattern,
            "candidate_ids": [str(item.id) for item in created_or_existing],
            "state_counts": counts,
        }
        _record_decision(
            engagement=engagement,
            idempotency_key=_rule_decision_key(engagement, rule),
            action=OrchestrationDecision.Action.RECON_EXPANSION_EVALUATED,
            rationale=(
                f"Expanded approved scope rule {rule.id} "
                f"({_plain(rule.target_kind)}: {rule.pattern}) into "
                f"{len(created_or_existing)} deduplicated candidate(s)."
            ),
            details=details,
        )
        record_audit_event(
            engagement=engagement,
            actor=actor,
            action=EngagementAuditEvent.Action.RECON_EXPANSION_EVALUATED,
            target_type="scope_rule",
            target_id=str(rule.id),
            summary=(
                f"Evaluated scope expansion for {_plain(rule.target_kind)} "
                f"{rule.pattern}: {len(created_or_existing)} candidate(s)."
            ),
            details=sanitize_data(details),
        )
        record_event(
            engagement=engagement,
            event_type="recon.expansion.evaluated",
            actor=actor,
            payload={
                **details,
                "summary": (
                    f"Expanded scope rule {rule.pattern} into "
                    f"{len(created_or_existing)} recon candidate(s)."
                ),
            },
        )
    return created_or_existing


def expand_scope_candidates(*, engagement: Engagement, actor=None) -> dict:
    """Deterministically evaluate unprocessed ALLOW scope rules into candidates."""
    if engagement.status != Engagement.Status.ACTIVE:
        return {"evaluated_rules": 0, "candidates": []}
    allow_rules = list(
        engagement.scope_rules.filter(
            rule_type=ScopeRule.RuleType.ALLOW
        ).order_by("created_at", "id")
    )
    evaluated = 0
    new_candidates: list[ReconCandidate] = []
    for rule in allow_rules:
        if OrchestrationDecision.objects.filter(
            idempotency_key=_rule_decision_key(engagement, rule)
        ).exists():
            continue
        # Resolve DNS outside database transactions; persist and audit after.
        descriptors = _evaluate_rule(engagement, rule)
        persisted = _persist_rule_evaluation(
            engagement=engagement,
            rule=rule,
            descriptors=descriptors,
            actor=actor,
        )
        evaluated += 1
        new_candidates.extend(persisted)
    return {"evaluated_rules": evaluated, "candidates": new_candidates}


def _expand_approved_marker(
    engagement: Engagement, marker: ReconCandidate
) -> list[dict]:
    sources = list(marker.sources or [])
    source = sources[0] if sources and isinstance(sources[0], dict) else {}
    metadata = marker.metadata if isinstance(marker.metadata, dict) else {}
    hard_limit = hard_expansion_limit()
    if marker.kind == ReconCandidate.Kind.CIDR:
        try:
            network = ipaddress.ip_network(marker.value, strict=True)
        except ValueError:
            return [
                {
                    "key": marker.key,
                    "kind": ReconCandidate.Kind.CIDR,
                    "value": marker.value,
                    "state": ReconCandidate.State.REJECTED,
                    "reason": "Invalid CIDR scope pattern.",
                    "resolved_addresses": [],
                    "sources": [source],
                    "metadata": {},
                }
            ]
        limit = min(int(metadata.get("requested_count") or hard_limit), hard_limit)
        descriptors = []
        for ip in _iter_network_hosts(network, limit):
            value = str(ip)
            decision = ScopeValidator(engagement).evaluate_target(value)
            if not decision.allowed:
                state = ReconCandidate.State.REJECTED
                reason = f"Scope validation rejected candidate: {decision.reason}"
            else:
                excluded = _excluded_ip(engagement, ip)
                blocked = excluded or _safety_block_reason(engagement, ip)
                if blocked:
                    state = ReconCandidate.State.REJECTED
                    reason = f"Candidate address blocked: {blocked}."
                else:
                    state = ReconCandidate.State.READY
                    reason = ""
            descriptors.append(
                {
                    "key": _candidate_key(ReconCandidate.Kind.IP, value),
                    "kind": ReconCandidate.Kind.IP,
                    "value": value,
                    "state": state,
                    "reason": reason,
                    "resolved_addresses": [value],
                    "sources": [source],
                    "metadata": {"resolution": "approved_cidr_expansion"},
                }
            )
        return descriptors
    if marker.kind == ReconCandidate.Kind.WILDCARD:
        pattern = marker.value.lower()
        base = pattern.removeprefix("*.")
        hosts = [f"{label}.{base}" for label in wildcard_labels()][:hard_limit]
        return [
            _evaluate_host_descriptor(
                engagement,
                value=host,
                kind=ReconCandidate.Kind.DOMAIN,
                source=source,
            )
            for host in hosts
        ]
    return []


def resolve_recon_expansion_gate(*, approval: ApprovalRequest, actor) -> dict:
    """Apply or reject an approved/rejected recon expansion gate (#56)."""
    engagement = approval.engagement
    marker = (
        ReconCandidate.objects.filter(engagement=engagement, approval=approval)
        .order_by("first_seen_at", "id")
        .first()
    )
    action = approval.action if isinstance(approval.action, dict) else {}
    if marker is None:
        target_kind = action.get("target_kind")
        pattern = str(action.get("pattern") or "")
        marker_kind = (
            ReconCandidate.Kind.WILDCARD
            if target_kind == ScopeRule.TargetKind.DOMAIN
            and pattern.startswith("*.")
            else ReconCandidate.Kind.CIDR
            if target_kind == ScopeRule.TargetKind.CIDR
            else ""
        )
        if marker_kind:
            marker = ReconCandidate.objects.filter(
                engagement=engagement,
                key=_candidate_key(marker_kind, pattern),
            ).first()

    if approval.status != ApprovalRequest.Status.APPROVED:
        if marker is not None and marker.state == ReconCandidate.State.PENDING_APPROVAL:
            marker.state = ReconCandidate.State.REJECTED
            marker.reason = (
                f"Expansion approval {approval.id} was not approved "
                f"(status={approval.status})."
            )
            marker.save(update_fields=["state", "reason", "updated_at"])
        details = {
            "approval_id": str(approval.id),
            "candidate_id": str(marker.id) if marker else None,
            "state": marker.state if marker else None,
        }
        _record_decision(
            engagement=engagement,
            idempotency_key=_decision_key(
                "recon-expansion-resolved", engagement.id, approval.id
            ),
            action=OrchestrationDecision.Action.RECON_CANDIDATE_REJECTED,
            rationale=(
                f"Recon expansion gate {approval.id} was {approval.status.lower()}; "
                "no candidates were expanded."
            ),
            details=details,
        )
        record_event(
            engagement=engagement,
            event_type="recon.expansion.resolved",
            actor=actor,
            payload={
                **details,
                "status": approval.status,
                "summary": (
                    f"Recon expansion gate {approval.id} was "
                    f"{approval.status.lower()}; no expansion applied."
                ),
            },
        )
        return {"expanded": False, "candidate_ids": []}

    if marker is None:
        raise ValueError("Approved recon expansion is missing its marker candidate.")
    if marker.state == ReconCandidate.State.EXPANDED:
        return {
            "expanded": True,
            "candidate_ids": list(
                ReconCandidate.objects.filter(
                    engagement=engagement,
                    metadata__resolution="approved_cidr_expansion",
                ).values_list("id", flat=True)
            ),
        }
    descriptors = _expand_approved_marker(engagement, marker)
    candidate_ids: list[str] = []
    with transaction.atomic():
        for descriptor in descriptors:
            candidate, _created = _persist_descriptor(
                engagement=engagement,
                descriptor=descriptor,
                actor=actor,
                approval_for_pending=False,
            )
            candidate_ids.append(str(candidate.id))
        marker.state = ReconCandidate.State.EXPANDED
        marker.reason = f"Expansion approval {approval.id} applied."
        marker.save(update_fields=["state", "reason", "updated_at"])
        details = {
            "approval_id": str(approval.id),
            "candidate_id": str(marker.id),
            "expanded_candidate_ids": candidate_ids,
            "count": len(candidate_ids),
        }
        _record_decision(
            engagement=engagement,
            idempotency_key=_decision_key(
                "recon-expansion-approved", engagement.id, approval.id
            ),
            action=OrchestrationDecision.Action.RECON_EXPANSION_APPROVED,
            rationale=(
                f"Approval {approval.id} authorized bounded expansion of "
                f"{marker.value} into {len(candidate_ids)} candidate(s)."
            ),
            details=details,
        )
        record_audit_event(
            engagement=engagement,
            actor=actor,
            action=EngagementAuditEvent.Action.RECON_EXPANSION_APPROVED,
            target_type="recon_candidate",
            target_id=str(marker.id),
            summary=f"Applied approved recon expansion for {marker.value}.",
            details=sanitize_data(details),
            rationale=str(approval.decision.rationale if hasattr(approval, "decision") else ""),
        )
        record_event(
            engagement=engagement,
            event_type="recon.expansion.approved",
            actor=actor,
            payload={
                **details,
                "summary": (
                    f"Applied approved recon expansion for {marker.value} "
                    f"({len(candidate_ids)} candidate(s))."
                ),
            },
        )
    from apps.agents.autonomy import kickoff_engagement

    kickoff_engagement(engagement=engagement, actor=actor)
    return {"expanded": True, "candidate_ids": candidate_ids}


def _decision_key(prefix: str, engagement_id, suffix) -> str:
    return f"{prefix}:{engagement_id}:{suffix}"[:200]


def expansion_summary(engagement: Engagement) -> dict:
    """Return an operator-visible summary of scope expansion decisions (#56)."""
    candidates = list(
        engagement.recon_candidates.select_related("approval").order_by(
            "first_seen_at", "id"
        )[:500]
    )
    counts: dict[str, int] = {state: 0 for state in ReconCandidate.State.values}
    for candidate in candidates:
        counts[candidate.state] = counts.get(candidate.state, 0) + 1
    rules = {}
    for candidate in candidates:
        for source in candidate.sources or []:
            if not isinstance(source, dict):
                continue
            rule_id = source.get("rule_id")
            if not rule_id:
                continue
            entry = rules.setdefault(
                rule_id,
                {
                    "scope_rule_id": rule_id,
                    "pattern": source.get("pattern"),
                    "target_kind": source.get("target_kind"),
                    "candidate_count": 0,
                    "state_counts": {},
                },
            )
            entry["candidate_count"] += 1
            entry["state_counts"][candidate.state] = (
                entry["state_counts"].get(candidate.state, 0) + 1
            )
    items = []
    for candidate in candidates:
        approval = candidate.approval if candidate.approval_id else None
        items.append(
            {
                "id": str(candidate.id),
                "kind": candidate.kind,
                "value": candidate.value,
                "state": candidate.state,
                "reason": candidate.reason,
                "resolved_addresses": list(candidate.resolved_addresses or []),
                "sources": list(candidate.sources or []),
                "approval_id": str(approval.id) if approval else None,
                "approval_status": approval.status if approval else None,
                "created_at": candidate.first_seen_at.isoformat(),
                "updated_at": candidate.updated_at.isoformat(),
            }
        )
    return {
        "schema_version": 1,
        "generated_at": timezone.now().isoformat(),
        "counts": counts,
        "total": len(candidates),
        "rules": sorted(rules.values(), key=lambda item: item["scope_rule_id"]),
        "candidates": items,
    }
