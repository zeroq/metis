import hashlib
import json
from typing import ClassVar

from django.db import migrations

ANONYMOUS_AUTH_CONTEXT = "anonymous"
ANONYMOUS_AUTH_ALIASES = frozenset(
    {"", "anonymous", "unauthenticated", "anon", "none", "unknown"}
)


def _canonical_auth(value):
    normalized = (value or "").strip().lower()
    if normalized in ANONYMOUS_AUTH_ALIASES:
        return ANONYMOUS_AUTH_CONTEXT
    return normalized


def _identity_key(target_id, endpoint, auth_context):
    identity = {
        "target_id": str(target_id),
        "method": endpoint.method,
        "scheme": endpoint.scheme,
        "host": endpoint.host,
        "port": endpoint.port,
        "path": endpoint.path,
        "auth_context": auth_context,
        "parameter_shape": sorted(
            str(item) for item in (endpoint.parameter_shape or [])
        ),
        "behavior": endpoint.behavior,
    }
    return hashlib.sha256(
        json.dumps(identity, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def _unique_extend(first, second):
    merged = []
    for item in [*(first or []), *(second or [])]:
        if item not in merged:
            merged.append(item)
    return merged


def _merge_metadata(winner, loser):
    winner_meta = winner.metadata if isinstance(winner.metadata, dict) else {}
    loser_meta = loser.metadata if isinstance(loser.metadata, dict) else {}
    merged = {**loser_meta, **winner_meta}
    for key in set(winner_meta) & set(loser_meta):
        left, right = winner_meta.get(key), loser_meta.get(key)
        if isinstance(left, list) and isinstance(right, list):
            merged[key] = _unique_extend(left, right)
    return merged


def _replace_id(value, old_id, new_id):
    if isinstance(value, str):
        return new_id if value == old_id else value
    if isinstance(value, list):
        replaced = []
        for item in value:
            updated = _replace_id(item, old_id, new_id)
            if updated not in replaced:
                replaced.append(updated)
        return replaced
    if isinstance(value, dict):
        return {
            key: _replace_id(item, old_id, new_id)
            for key, item in value.items()
        }
    return value


def canonicalize_endpoints(apps, schema_editor):
    Endpoint = apps.get_model("targets", "Endpoint")
    Finding = apps.get_model("findings", "Finding")
    TrafficExchange = apps.get_model("traffic", "TrafficExchange")
    EvidenceArtifact = apps.get_model("evidence", "EvidenceArtifact")
    ReconCoverage = apps.get_model("engagements", "ReconCoverage")
    Task = apps.get_model("tasks", "Task")
    through = Endpoint.tasks.through

    confidence_rank = {"LOW": 0, "MEDIUM": 1, "HIGH": 2}
    validation_rank = {
        "UNVALIDATED": 0,
        "CANDIDATE": 1,
        "REJECTED": 2,
        "VALIDATED": 3,
    }

    groups = {}
    for endpoint in Endpoint.objects.all().order_by("created_at", "id"):
        canonical_auth = _canonical_auth(endpoint.auth_context)
        canonical_key = _identity_key(
            endpoint.target_id, endpoint, canonical_auth
        )
        groups.setdefault(
            (endpoint.engagement_id, endpoint.target_id, canonical_key), []
        ).append((endpoint, canonical_auth, canonical_key))

    for (_engagement_id, _target_id, canonical_key), entries in groups.items():
        winner = next(
            (
                entry[0]
                for entry in entries
                if entry[0].normalized_key == canonical_key
            ),
            entries[0][0],
        )
        canonical_auth = _canonical_auth(winner.auth_context)
        losers = [entry[0] for entry in entries if entry[0].id != winner.id]

        for loser in losers:
            winner.provenance = _unique_extend(
                winner.provenance, loser.provenance
            )
            winner.metadata = _merge_metadata(winner, loser)
            winner.technology_hints = _unique_extend(
                winner.technology_hints, loser.technology_hints
            )
            winner.parameters = {
                **(loser.parameters or {}),
                **(winner.parameters or {}),
            }
            for field in (
                "request_ref",
                "response_ref",
                "discovery_source",
                "source_task_id",
                "source_agent_run_id",
                "discovered_by_id",
            ):
                if not getattr(winner, field) and getattr(loser, field):
                    setattr(winner, field, getattr(loser, field))
            if (
                confidence_rank.get(loser.confidence, 0)
                > confidence_rank.get(winner.confidence, 0)
            ):
                winner.confidence = loser.confidence
            if (
                validation_rank.get(loser.validation_status, 0)
                > validation_rank.get(winner.validation_status, 0)
            ):
                winner.validation_status = loser.validation_status
            if loser.first_seen_at and (
                winner.first_seen_at is None
                or loser.first_seen_at < winner.first_seen_at
            ):
                winner.first_seen_at = loser.first_seen_at
            if loser.last_seen_at and (
                winner.last_seen_at is None
                or loser.last_seen_at > winner.last_seen_at
            ):
                winner.last_seen_at = loser.last_seen_at

            winner_task_ids = set(
                through.objects.filter(endpoint_id=winner.id).values_list(
                    "task_id", flat=True
                )
            )
            for link in through.objects.filter(endpoint_id=loser.id):
                if link.task_id in winner_task_ids:
                    link.delete()
                else:
                    link.endpoint_id = winner.id
                    link.save(update_fields=["endpoint"])
                    winner_task_ids.add(link.task_id)

            Finding.objects.filter(endpoint_id=loser.id).update(
                endpoint_id=winner.id
            )
            TrafficExchange.objects.filter(endpoint_id=loser.id).update(
                endpoint_id=winner.id
            )
            EvidenceArtifact.objects.filter(endpoint_id=loser.id).update(
                endpoint_id=winner.id
            )
            for task in Task.objects.filter(
                engagement_id=winner.engagement_id
            ).iterator():
                metadata = task.metadata if isinstance(task.metadata, dict) else {}
                updated = _replace_id(metadata, str(loser.id), str(winner.id))
                if updated != metadata:
                    task.metadata = updated
                    task.save(update_fields=["metadata"])
            for coverage in ReconCoverage.objects.filter(
                engagement_id=winner.engagement_id
            ).iterator():
                changed_fields = []
                for field in (
                    "observed_endpoint_ids",
                    "delivered_endpoint_ids",
                    "provenance",
                    "metadata",
                ):
                    current = getattr(coverage, field)
                    updated = _replace_id(
                        current, str(loser.id), str(winner.id)
                    )
                    if updated != current:
                        setattr(coverage, field, updated)
                        changed_fields.append(field)
                if changed_fields:
                    coverage.save(update_fields=changed_fields)
            loser.delete()

        updated_fields = []
        if winner.auth_context != canonical_auth:
            winner.auth_context = canonical_auth
            updated_fields.append("auth_context")
        if winner.normalized_key != canonical_key:
            winner.normalized_key = canonical_key
            updated_fields.append("normalized_key")
        if losers:
            winner.save()
        elif updated_fields:
            winner.save(update_fields=updated_fields)


class Migration(migrations.Migration):

    dependencies: ClassVar[list] = [
        ("targets", "0001_initial"),
        ("engagements", "0015_alter_engagementauditevent_action_reconcoverage"),
        ("findings", "0003_finding_idempotency"),
        ("traffic", "0001_initial"),
    ]

    operations: ClassVar[list] = [
        migrations.RunPython(canonicalize_endpoints, migrations.RunPython.noop),
    ]
