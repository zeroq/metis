import hashlib
from typing import ClassVar

from django.db import migrations

ANONYMOUS_AUTH_CONTEXT = "anonymous"
ANONYMOUS_AUTH_ALIASES = frozenset(
    {"", "anonymous", "unauthenticated", "anon", "none", "unknown"}
)


def _canonical_variant_auth(scheme, auth_context):
    scheme_value = (scheme or "").strip().lower()
    raw_auth = (auth_context or "").strip().lower()
    if not scheme_value and not raw_auth:
        return ""
    if raw_auth in ANONYMOUS_AUTH_ALIASES:
        return ANONYMOUS_AUTH_CONTEXT
    return raw_auth


def _branch_key(engagement_id, target_id, agent_role, scheme, auth_context):
    base = f"followup:{engagement_id}:{target_id}:{agent_role}"
    scheme = (scheme or "").strip().lower()
    auth_context = (auth_context or "").strip().lower()
    if not scheme and not auth_context:
        return base[:200]
    auth_digest = (
        hashlib.sha256(auth_context.encode("utf-8")).hexdigest()[:12]
        if auth_context
        else ""
    )
    variant = f"{scheme or 'any'}:{auth_digest or 'default'}"
    return f"{base}:{variant}"[:200]


def _unique_extend(first, second):
    merged = []
    for item in [*(first or []), *(second or [])]:
        if item not in merged:
            merged.append(item)
    return merged


def _merge_dict(left, right):
    left = left if isinstance(left, dict) else {}
    right = right if isinstance(right, dict) else {}
    merged = {**right, **left}
    for key in set(left) & set(right):
        if isinstance(left[key], list) and isinstance(right[key], list):
            merged[key] = _unique_extend(left[key], right[key])
        elif isinstance(left[key], dict) and isinstance(right[key], dict):
            merged[key] = _merge_dict(left[key], right[key])
    return merged


def canonicalize_recon_coverage(apps, schema_editor):
    ReconCoverage = apps.get_model("engagements", "ReconCoverage")
    follow_ups = list(
        ReconCoverage.objects.filter(stage="FOLLOW_UP").order_by("created_at", "id")
    )
    groups = {}
    for coverage in follow_ups:
        scheme = (coverage.variant_scheme or "").strip().lower()
        auth = _canonical_variant_auth(scheme, coverage.variant_auth)
        canonical_key = _branch_key(
            coverage.engagement_id,
            coverage.target_id,
            coverage.agent_role,
            scheme,
            auth,
        )
        groups.setdefault(
            (
                coverage.engagement_id,
                coverage.target_id,
                coverage.agent_role,
                canonical_key,
            ),
            [],
        ).append((coverage, scheme, auth, canonical_key))

    for (_engagement_id, _target_id, _role, canonical_key), entries in groups.items():
        winner = next(
            (
                entry[0]
                for entry in entries
                if entry[0].branch_key == canonical_key
            ),
            entries[0][0],
        )
        scheme = (winner.variant_scheme or "").strip().lower()
        canonical_auth = _canonical_variant_auth(scheme, winner.variant_auth)
        losers = [entry[0] for entry in entries if entry[0].id != winner.id]

        for loser in losers:
            winner.observed_hosts = _unique_extend(
                winner.observed_hosts, loser.observed_hosts
            )
            winner.observed_urls = _unique_extend(
                winner.observed_urls, loser.observed_urls
            )
            winner.observed_endpoint_ids = _unique_extend(
                winner.observed_endpoint_ids, loser.observed_endpoint_ids
            )
            winner.delivered_endpoint_ids = _unique_extend(
                winner.delivered_endpoint_ids, loser.delivered_endpoint_ids
            )
            winner.observed_ports = _unique_extend(
                winner.observed_ports, loser.observed_ports
            )
            winner.delivered_ports = _unique_extend(
                winner.delivered_ports, loser.delivered_ports
            )
            winner.skipped = _unique_extend(winner.skipped, loser.skipped)
            winner.provenance = _merge_dict(
                winner.provenance, loser.provenance
            )
            winner.metadata = _merge_dict(winner.metadata, loser.metadata)
            winner.retry_count = max(winner.retry_count, loser.retry_count)
            if not winner.task_id and loser.task_id:
                winner.task_id = loser.task_id
            if not winner.attention_request_id and loser.attention_request_id:
                winner.attention_request_id = loser.attention_request_id
            if not winner.reason and loser.reason:
                winner.reason = loser.reason
            if loser.last_transition_at and (
                winner.last_transition_at is None
                or loser.last_transition_at > winner.last_transition_at
            ):
                winner.last_transition_at = loser.last_transition_at
            loser.delete()

        winner.branch_key = canonical_key
        winner.variant_scheme = scheme
        winner.variant_auth = canonical_auth
        winner.save()


class Migration(migrations.Migration):

    dependencies: ClassVar[list] = [
        ("engagements", "0020_engagement_completion_policy_and_more"),
        ("targets", "0002_canonicalize_endpoint_auth_context"),
    ]

    operations: ClassVar[list] = [
        migrations.RunPython(
            canonicalize_recon_coverage, migrations.RunPython.noop
        ),
    ]
