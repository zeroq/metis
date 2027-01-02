"""Deterministic, auditable report generation from confirmed findings.

Reports are snapshots of an engagement's CONFIRMED findings and the evidence
artifacts directly linked to those findings or referenced through
``TrafficFindingBinding`` rows. Markdown, HTML, PDF, and a JSON manifest are
committed together to the Git artifact store with actor attribution; hashes
and provenance are also recorded in SQLite. Git I/O is always performed
outside database transactions.

Layouts come from versioned YAML templates under ``report-templates/`` in the
repository, so each report records the template version, path, digest, and
commit that produced it.
"""

from __future__ import annotations

import hashlib
import html
import json
import re
import uuid

import yaml
from apps.accounts.permissions import (
    can_generate_reports,
    can_release_reports,
    can_review_reports,
)
from apps.engagements.audit import record_audit_event
from apps.engagements.models import EngagementAuditEvent
from apps.events.services import record_event
from apps.evidence import services as evidence_services
from apps.evidence.models import EvidenceArtifact
from apps.findings.models import Finding
from apps.gitstore.service import GitStoreService
from apps.traffic.models import TrafficFindingBinding
from django.db import transaction
from django.db.models import Q
from django.utils import timezone
from jsonschema import Draft202012Validator
from jsonschema import ValidationError as JsonSchemaValidationError
from rest_framework.exceptions import PermissionDenied, ValidationError

from .models import Report

TEMPLATE_DIRECTORY = "report-templates"


def _clean_text(value) -> str:
    return (value or "").replace("\r\n", "\n").replace("\r", "\n").strip()


def _finding_provenance(finding: Finding) -> dict:
    reviewer = finding.reviewed_by.get_username() if finding.reviewed_by else ""
    task_ids = sorted(str(task.id) for task in finding.tasks.all())
    data = {
        "id": str(finding.id),
        "title": finding.title,
        "description": finding.description,
        "status": finding.status,
        "severity": finding.severity,
        "confidence": finding.confidence,
        "target_id": str(finding.target_id) if finding.target_id else None,
        "endpoint_id": str(finding.endpoint_id) if finding.endpoint_id else None,
        "validation_rationale": finding.validation_rationale,
        "reviewed_by": reviewer,
        "reviewed_at": finding.reviewed_at.isoformat() if finding.reviewed_at else None,
        "task_ids": task_ids,
    }
    return data


def _evidence_provenance(
    evidence: EvidenceArtifact, *, traffic_bindings: list[dict] | None = None
) -> dict:
    tool_invocation = None
    if evidence.tool_invocation_id:
        tool = evidence.tool_invocation
        tool_invocation = {
            "id": str(tool.id),
            "tool_id": tool.tool_id,
            "tool_version": tool.tool_version,
            "execution_isolation": tool.isolation_mode,
        }
    provenance = evidence.provenance if isinstance(evidence.provenance, dict) else {}
    capture_incomplete = bool(
        provenance.get("body_incomplete") or provenance.get("body_truncated")
    )
    data = {
        "id": str(evidence.id),
        "artifact_type": evidence.artifact_type,
        "media_type": evidence.media_type,
        "storage_ref": evidence.storage_ref,
        "sha256": evidence.sha256,
        "size_bytes": evidence.size_bytes,
        "classification": evidence.classification,
        "redaction_status": evidence.redaction_status,
        "provenance": evidence.provenance,
        "finding_id": str(evidence.finding_id) if evidence.finding_id else None,
        "endpoint_id": str(evidence.endpoint_id) if evidence.endpoint_id else None,
        "target_id": str(evidence.target_id) if evidence.target_id else None,
        "task_id": str(evidence.task_id) if evidence.task_id else None,
        "agent_run_id": str(evidence.agent_run_id) if evidence.agent_run_id else None,
        "captured_by": (
            evidence.captured_by.get_username() if evidence.captured_by else None
        ),
        "derived_from": (
            str(evidence.derived_from_id) if evidence.derived_from_id else None
        ),
        "derivation_reason": evidence.derivation_reason,
        "tool_invocation": tool_invocation,
        "capture_incomplete": capture_incomplete,
        "capture_incomplete_reason": (
            str(provenance.get("incomplete_reason") or "")
            or ("size_limit" if capture_incomplete else "")
        ),
        "capture_bytes_received": provenance.get("bytes_received"),
        "capture_expected_length": provenance.get("expected_length"),
        "capture_read_error": str(provenance.get("read_error") or ""),
    }
    if traffic_bindings:
        data["traffic_bindings"] = list(traffic_bindings)
    return data


def _report_source_context(engagement):
    """Collect confirmed findings and directly/traffic-linked evidence."""
    findings = list(
        engagement.findings.filter(status=Finding.Status.CONFIRMED)
        .select_related("target", "endpoint", "reviewed_by")
        .prefetch_related("tasks")
        .order_by("id")
    )
    finding_ids = [finding.id for finding in findings]

    # Traffic capture evidence is linked to findings through
    # TrafficFindingBinding and keeps finding_id=NULL on the artifact itself.
    # Collect those bindings so bound HTTP evidence appears in report
    # provenance and safe-export checks (#89).
    bindings_by_artifact: dict[uuid.UUID, list[dict]] = {}
    traffic_artifact_ids: set[uuid.UUID] = set()
    if finding_ids:
        bindings = (
            TrafficFindingBinding.objects.filter(
                engagement=engagement,
                finding_id__in=finding_ids,
            )
            .values(
                "id",
                "finding_id",
                "exchange_id",
                "role",
                "exchange__request_evidence_id",
                "exchange__response_evidence_id",
            )
            .order_by("finding_id", "exchange_id", "id")
        )
        for binding in bindings:
            entry = {
                "binding_id": str(binding["id"]),
                "finding_id": str(binding["finding_id"]),
                "exchange_id": str(binding["exchange_id"]),
                "role": binding["role"],
            }
            for artifact_key in (
                "exchange__request_evidence_id",
                "exchange__response_evidence_id",
            ):
                artifact_id = binding[artifact_key]
                if not artifact_id:
                    continue
                traffic_artifact_ids.add(artifact_id)
                bindings_by_artifact.setdefault(artifact_id, []).append(entry)

    sources = list(
        EvidenceArtifact.objects.filter(
            engagement=engagement,
            purged_at__isnull=True,
        )
        .filter(Q(finding_id__in=finding_ids) | Q(id__in=traffic_artifact_ids))
        .select_related("captured_by", "tool_invocation")
        .order_by("id")
    )
    return findings, sources, bindings_by_artifact


def _gather_report_candidates(engagement, sources):
    """Return linked artifacts plus their derived descendants and lineage maps."""
    all_ids = {artifact.id for artifact in sources}
    parent_by_id: dict[uuid.UUID, uuid.UUID | None] = {
        artifact.id: artifact.derived_from_id for artifact in sources
    }
    frontier = set(all_ids)
    while frontier:
        children = list(
            EvidenceArtifact.objects.filter(
                engagement=engagement,
                derived_from_id__in=frontier,
                purged_at__isnull=True,
            ).values_list("id", "derived_from_id")
        )
        new_ids: set[uuid.UUID] = set()
        for child_id, parent_id in children:
            parent_by_id[child_id] = parent_id
            if child_id not in all_ids:
                all_ids.add(child_id)
                new_ids.add(child_id)
        frontier = new_ids
    candidates = list(
        EvidenceArtifact.objects.filter(
            engagement=engagement,
            id__in=all_ids,
            purged_at__isnull=True,
        )
        .select_related("captured_by", "tool_invocation")
        .order_by("id")
    )
    candidate_ids = {artifact.id for artifact in candidates}
    children_by_id: dict[uuid.UUID, list[uuid.UUID]] = {}
    for child_id, parent_id in parent_by_id.items():
        if parent_id in candidate_ids and child_id in candidate_ids:
            children_by_id.setdefault(parent_id, []).append(child_id)
    for child_ids in children_by_id.values():
        child_ids.sort(key=str)
    return candidates, parent_by_id, children_by_id


def _traffic_bindings_for_artifact(
    artifact_id: uuid.UUID,
    bindings_by_artifact: dict[uuid.UUID, list[dict]],
    parent_by_id: dict[uuid.UUID, uuid.UUID | None],
) -> list[dict]:
    """Include bindings inherited by a safe derivative from its source artifact."""
    entries: list[dict] = []
    seen: set[tuple[str, str, str, str]] = set()
    visited: set[uuid.UUID] = set()
    current: uuid.UUID | None = artifact_id
    while current is not None and current not in visited:
        visited.add(current)
        for entry in bindings_by_artifact.get(current, []):
            key = (
                entry["binding_id"],
                entry["finding_id"],
                entry["exchange_id"],
                entry["role"],
            )
            if key not in seen:
                seen.add(key)
                entries.append(entry)
        current = parent_by_id.get(current)
    return entries


def _first_safe_descendant(
    artifact_id: uuid.UUID,
    children_by_id: dict[uuid.UUID, list[uuid.UUID]],
    safe_ids: set[uuid.UUID],
    memo: dict[uuid.UUID, uuid.UUID | None],
) -> uuid.UUID | None:
    if artifact_id in memo:
        return memo[artifact_id]
    memo[artifact_id] = None
    for child_id in children_by_id.get(artifact_id, []):
        if child_id in safe_ids:
            memo[artifact_id] = child_id
            return child_id
        found = _first_safe_descendant(child_id, children_by_id, safe_ids, memo)
        if found is not None:
            memo[artifact_id] = found
            return found
    return None


def _report_evidence_action(artifact: EvidenceArtifact, reason: str) -> dict:
    if reason == "restricted classification":
        return {
            "action": "restricted_classification",
            "action_label": (
                "Restricted evidence is always excluded from report evidence. "
                "After release, use the audited export-override approval or "
                "provide a separately classified safe derivative."
            ),
            "can_auto_prepare": False,
        }
    if reason in ("unredacted original", "sensitive-data review required"):
        return {
            "action": "create_redacted_derivative",
            "action_label": (
                "Create a redacted derivative from this artifact, then "
                "regenerate the report so the safe derivative is included."
            ),
            "can_auto_prepare": True,
        }
    return {
        "action": "review_evidence",
        "action_label": (
            "Review this artifact's integrity and status, resolve the issue, "
            "then regenerate the report."
        ),
        "can_auto_prepare": False,
    }


def _excluded_evidence_entry(
    artifact: EvidenceArtifact,
    reason: str,
    *,
    replacement_id: uuid.UUID | None = None,
) -> dict:
    action = _report_evidence_action(artifact, reason)
    entry = {
        "id": str(artifact.id),
        "reason": reason,
        "artifact_type": artifact.artifact_type,
        "classification": artifact.classification,
        "redaction_status": artifact.redaction_status,
        "scan_status": artifact.scan_status,
        "requires_review": artifact.requires_review,
        "action": action["action"],
        "action_label": action["action_label"],
        "can_auto_prepare": action["can_auto_prepare"],
    }
    if replacement_id is not None:
        entry["resolved_by_derivative_id"] = str(replacement_id)
        entry["resolved"] = True
    else:
        entry["resolved"] = False
    return entry


def _collect_source(
    engagement,
) -> tuple[list[dict], list[dict], str, list[dict]]:
    findings, sources, bindings_by_artifact = _report_source_context(engagement)
    candidates, parent_by_id, children_by_id = _gather_report_candidates(
        engagement, sources
    )
    safe_ids = {
        artifact.id
        for artifact in candidates
        if evidence_services.artifact_export_safe(artifact)[0]
    }
    descendant_memo: dict[uuid.UUID, uuid.UUID | None] = {}
    finding_items = [_finding_provenance(finding) for finding in findings]
    evidence_items: list[dict] = []
    excluded_evidence: list[dict] = []
    for item in candidates:
        item_id = item.id
        safe, reason = evidence_services.artifact_export_safe(item)
        if safe:
            evidence_items.append(
                _evidence_provenance(
                    item,
                    traffic_bindings=_traffic_bindings_for_artifact(
                        item.id, bindings_by_artifact, parent_by_id
                    ),
                )
            )
        else:
            replacement_id = _first_safe_descendant(
                item_id, children_by_id, safe_ids, descendant_memo
            )
            # Never embed restricted/unredacted metadata in report artifacts
            # until an explicit export override is approved (#55). Safe
            # derivatives are referenced by id so export safety can treat the
            # original exclusion as resolved without weakening unsafe payloads.
            excluded_evidence.append(
                _excluded_evidence_entry(
                    item, reason, replacement_id=replacement_id
                )
            )
    source_payload = {
        "engagement_id": str(engagement.id),
        "engagement_slug": engagement.slug,
        "findings": finding_items,
        "evidence": evidence_items,
        "excluded_unsafe_evidence": excluded_evidence,
    }
    source_hash = hashlib.sha256(
        json.dumps(source_payload, sort_keys=True, separators=(",", ":"), default=str).encode(
            "utf-8"
        )
    ).hexdigest()
    return finding_items, evidence_items, source_hash, excluded_evidence


def report_evidence_readiness(engagement) -> dict:
    """Describe which linked evidence is report-safe and what action is needed."""
    _findings, sources, _bindings = _report_source_context(engagement)
    candidates, _parent_by_id, children_by_id = _gather_report_candidates(
        engagement, sources
    )
    safe_ids = {
        artifact.id
        for artifact in candidates
        if evidence_services.artifact_export_safe(artifact)[0]
    }
    descendant_memo: dict[uuid.UUID, uuid.UUID | None] = {}
    source_ids = {artifact.id for artifact in sources}
    # A derivative created from a linked original inherits the finding link;
    # treat it as a replacement for that original rather than a separate
    # source artifact in the readiness summary.
    primary_sources = [
        artifact
        for artifact in sources
        if not (
            artifact.derived_from_id is not None
            and artifact.derived_from_id in source_ids
        )
    ]
    excluded_entries: list[dict] = []
    safe_count = 0
    prepared_count = 0
    for artifact in primary_sources:
        safe, reason = evidence_services.artifact_export_safe(artifact)
        if safe:
            safe_count += 1
            continue
        replacement_id = _first_safe_descendant(
            artifact.id, children_by_id, safe_ids, descendant_memo
        )
        entry = _excluded_evidence_entry(
            artifact, reason, replacement_id=replacement_id
        )
        if replacement_id is not None:
            prepared_count += 1
            entry["can_auto_prepare"] = False
            entry["action"] = "none"
            entry["action_label"] = (
                "A safe redacted derivative is ready to be included in the "
                "next report snapshot."
            )
        excluded_entries.append(entry)

    unresolved = [entry for entry in excluded_entries if not entry.get("resolved")]
    auto_preparable_count = sum(
        1 for entry in unresolved if entry.get("can_auto_prepare")
    )
    next_steps: list[str] = []
    if not primary_sources:
        next_steps.append(
            "Link evidence to confirmed findings or traffic bindings before "
            "generating a report."
        )
    if auto_preparable_count:
        next_steps.append(
            f"Prepare {auto_preparable_count} safe redacted derivative(s), "
            "then regenerate any existing report snapshot."
        )
    manual_labels = {
        entry["action_label"]
        for entry in unresolved
        if not entry.get("can_auto_prepare")
    }
    next_steps.extend(sorted(manual_labels))
    if primary_sources and not unresolved:
        if prepared_count:
            next_steps.append(
                "Safe derivatives are prepared; generate or regenerate the "
                "report to include their provenance."
            )
        else:
            next_steps.append(
                "All linked evidence is report-safe; generate or regenerate "
                "the report."
            )
    return {
        "engagement_id": str(engagement.id),
        "linked_evidence_count": len(primary_sources),
        "safe_evidence_count": safe_count + prepared_count,
        "derivative_prepared_count": prepared_count,
        "excluded_evidence_count": len(excluded_entries),
        "unresolved_evidence_count": len(unresolved),
        "auto_preparable_count": auto_preparable_count,
        "ready": len(unresolved) == 0,
        "excluded_evidence": excluded_entries,
        "next_steps": next_steps,
    }


def prepare_report_evidence(
    engagement,
    *,
    actor=None,
    artifact_ids: set[str] | None = None,
) -> dict:
    """Create immutable safe derivatives for report-linked evidence when eligible."""
    readiness = report_evidence_readiness(engagement)
    selected_ids = (
        {str(value) for value in artifact_ids}
        if artifact_ids is not None
        else None
    )
    created: list[dict] = []
    blocked: list[dict] = []
    for entry in readiness["excluded_evidence"]:
        if entry.get("resolved"):
            continue
        if selected_ids is not None and entry["id"] not in selected_ids:
            continue
        if not entry.get("can_auto_prepare"):
            blocked.append(
                {
                    "id": entry["id"],
                    "reason": entry["reason"],
                    "action": entry["action"],
                    "message": entry["action_label"],
                }
            )
            continue
        artifact = EvidenceArtifact.objects.filter(
            id=entry["id"], engagement=engagement, purged_at__isnull=True
        ).first()
        if artifact is None:
            blocked.append(
                {
                    "id": entry["id"],
                    "reason": entry["reason"],
                    "action": entry["action"],
                    "message": "Evidence artifact is no longer available.",
                }
            )
            continue
        try:
            derivative = evidence_services.create_redacted_derivative(
                artifact=artifact,
                actor=actor,
                derivation_reason=(
                    "Prepared safe redacted derivative for report evidence."
                ),
            )
        except ValidationError:
            blocked.append(
                {
                    "id": entry["id"],
                    "reason": entry["reason"],
                    "action": entry["action"],
                    "message": (
                        "Automatic redaction failed; review this artifact in "
                        "the evidence browser."
                    ),
                }
            )
            continue
        redaction = (derivative.provenance or {}).get("redaction") or {}
        created.append(
            {
                "source_artifact_id": str(artifact.id),
                "derivative_id": str(derivative.id),
                "derivative_sha256": derivative.sha256,
                "changed": bool(redaction.get("changed")),
                "matched_rules": list(redaction.get("matched_rules") or []),
            }
        )
    if created:
        correlation_id = str(uuid.uuid4())
        record_event(
            engagement=engagement,
            event_type="report.evidence_prepared",
            actor=actor,
            payload={
                "created_count": len(created),
                "source_artifact_ids": [
                    item["source_artifact_id"] for item in created
                ],
                "derivative_ids": [item["derivative_id"] for item in created],
                "summary": (
                    f"Prepared {len(created)} safe evidence derivative(s) "
                    "for reporting."
                ),
            },
            correlation_id=correlation_id,
        )
    return {
        "created_derivatives": created,
        "blocked": blocked,
        "readiness": report_evidence_readiness(engagement),
    }


def report_export_safety(report: Report) -> tuple[bool, list[dict]]:
    """Return (safe, unsafe_items) for a report snapshot against current policy."""
    metadata = report.metadata or {}
    evidence_items = list(metadata.get("evidence") or [])
    included_ids = {
        str(item.get("id")) for item in evidence_items if item.get("id")
    }
    unsafe: list[dict] = []
    for excluded in list(metadata.get("excluded_unsafe_evidence") or []):
        replacement_id = str(excluded.get("resolved_by_derivative_id") or "")
        if replacement_id and replacement_id in included_ids:
            # The unsafe original is omitted from the snapshot and its safe
            # derivative is embedded with provenance (report evidence workflow).
            continue
        unsafe.append(dict(excluded))
    evidence_ids = [item.get("id") for item in evidence_items if item.get("id")]
    current = {
        str(artifact.id): artifact
        for artifact in EvidenceArtifact.objects.filter(
            engagement=report.engagement, id__in=evidence_ids
        ).select_related("engagement")
    }
    policy = evidence_services.evidence_policy_for(report.engagement)
    requires_redaction = bool(policy.get("require_redaction_by_default", True))
    for item in evidence_items:
        item_id = str(item.get("id"))
        classification = item.get("classification")
        redaction_status = item.get("redaction_status")
        if classification == EvidenceArtifact.Classification.RESTRICTED:
            unsafe.append({"id": item_id, "reason": "restricted classification"})
        elif requires_redaction and redaction_status in (
            EvidenceArtifact.RedactionStatus.ORIGINAL,
            EvidenceArtifact.RedactionStatus.PENDING,
        ):
            unsafe.append({"id": item_id, "reason": "unredacted original"})
        artifact = current.get(item_id)
        if artifact is not None:
            safe, reason = evidence_services.artifact_export_safe(artifact)
            if not safe:
                unsafe.append({"id": item_id, "reason": reason})
    # Deduplicate by id/reason.
    deduped: dict[tuple[str, str], dict] = {}
    for item in unsafe:
        deduped[(str(item.get("id") or ""), str(item.get("reason") or ""))] = item
    return (len(deduped) == 0), list(deduped.values())


def _render_findings(findings: list[dict]) -> str:
    if not findings:
        return "_No confirmed findings._\n"
    blocks: list[str] = []
    for index, finding in enumerate(findings, start=1):
        lines = [
            f"### Finding {index}: {finding['title'] or '(untitled)'}",
            "",
            f"- **ID:** `{finding['id']}`",
            f"- **Status:** {finding['status']}",
            f"- **Severity / confidence:** {finding['severity']} / {finding['confidence']}",
        ]
        if finding["target_id"]:
            lines.append(f"- **Target ID:** `{finding['target_id']}`")
        if finding["endpoint_id"]:
            lines.append(f"- **Endpoint ID:** `{finding['endpoint_id']}`")
        if finding["task_ids"]:
            lines.append(
                "- **Tasks:** " + ", ".join(f"`{task_id}`" for task_id in finding["task_ids"])
            )
        if finding["reviewed_by"]:
            lines.append(
                f"- **Reviewed by:** {finding['reviewed_by']}"
                + (
                    f" at {finding['reviewed_at']}"
                    if finding["reviewed_at"]
                    else ""
                )
            )
        if finding["validation_rationale"]:
            lines.append(f"- **Validation rationale:** {finding['validation_rationale']}")
        if finding["description"]:
            lines.extend(["", _clean_text(finding["description"])])
        blocks.append("\n".join(lines))
    return "\n\n".join(blocks) + "\n"


def _render_evidence(evidence_items: list[dict]) -> str:
    if not evidence_items:
        return "_No linked evidence artifacts._\n"
    lines: list[str] = []
    for item in evidence_items:
        lines.append(
            f"- **{item['artifact_type']}** `{item['id']}` — "
            f"{item['media_type']}, {item['size_bytes']} bytes, "
            f"classification {item['classification']}, "
            f"redaction {item['redaction_status']}"
        )
        lines.append(f"  - SHA-256: `{item['sha256']}`")
        lines.append(f"  - Storage reference: `{item['storage_ref']}`")
        lines.append(f"  - Linked finding: `{item['finding_id']}`")
        if item.get("derived_from"):
            lines.append(f"  - Derived from: `{item['derived_from']}`")
            lines.append(
                f"  - Derivation reason: {item.get('derivation_reason') or ''}"
            )
        for binding in item.get("traffic_bindings") or []:
            lines.append(
                f"  - Traffic binding: {binding['role']} to finding "
                f"`{binding['finding_id']}` (exchange `{binding['exchange_id']}`, "
                f"binding `{binding['binding_id']}`)"
            )
        if item["tool_invocation"]:
            tool = item["tool_invocation"]
            line = f"  - Tool: `{tool['tool_id']}` v{tool['tool_version']}"
            if tool.get("execution_isolation"):
                line += f" ({tool['execution_isolation']})"
            lines.append(line)
        if item["agent_run_id"]:
            lines.append(f"  - Agent run: `{item['agent_run_id']}`")
        if item["captured_by"]:
            lines.append(f"  - Captured by: {item['captured_by']}")
        if item.get("capture_incomplete"):
            detail = (
                f"reason {item.get('capture_incomplete_reason') or 'unknown'}, "
                f"bytes received {item.get('capture_bytes_received')}"
            )
            if item.get("capture_expected_length") is not None:
                detail += f", expected length {item['capture_expected_length']}"
            if item.get("capture_read_error"):
                detail += f", read error {item['capture_read_error']}"
            lines.append(
                f"  - **Capture incomplete (partial response, not complete evidence):** {detail}"
            )
        if item["provenance"]:
            lines.append(
                "  - Provenance: `"
                + json.dumps(item["provenance"], sort_keys=True, default=str)
                + "`"
            )
    return "\n".join(lines) + "\n"


def _load_report_template(
    git_service: GitStoreService, template: str
) -> tuple[dict, dict]:
    """Load and validate a versioned report template from the Git repository."""
    relative_path = f"{TEMPLATE_DIRECTORY}/{template.lower()}.yaml"
    try:
        schema_text = git_service.read_text("schemas/report-template.schema.json")
        schema = json.loads(schema_text)
        validator = Draft202012Validator(schema)
        template_text = git_service.read_text(relative_path)
    except Exception as exc:  # GitStoreError/OSError/JSON errors sanitized
        raise ValidationError(
            {"template": f"Report template '{template}' is unavailable in Git."}
        ) from exc
    try:
        data = yaml.safe_load(template_text)
    except yaml.YAMLError as exc:
        raise ValidationError(
            {"template": f"Report template '{template}' is not valid YAML."}
        ) from exc
    if not isinstance(data, dict):
        raise ValidationError(
            {"template": f"Report template '{template}' must be a mapping."}
        )
    try:
        validator.validate(data)
    except JsonSchemaValidationError as exc:
        raise ValidationError(
            {"template": f"Report template validation failed: {exc.message}"}
        ) from exc
    if data.get("id") != template:
        raise ValidationError(
            {"template": "Report template id does not match the requested template."}
        )
    provenance = {
        "id": data["id"],
        "version": str(data["version"]),
        "name": str(data.get("name") or data["id"]),
        "description": str(data.get("description") or ""),
        "path": relative_path,
        "sha256": hashlib.sha256(template_text.encode("utf-8")).hexdigest(),
        "commit_hash": git_service.last_commit_hash(relative_path),
    }
    return data, provenance


# A small, deterministic, escaping Markdown renderer for self-contained HTML
# report artifacts. It intentionally supports only the constructs the report
# templates emit; all source text is HTML-escaped before markup is applied.
_INLINE_CODE_RE = re.compile(r"`([^`]+)`")
_BOLD_RE = re.compile(r"\*\*([^*]+)\*\*")


def _inline_html(text: str) -> str:
    escaped = html.escape(text, quote=False)
    escaped = _BOLD_RE.sub(lambda m: f"<strong>{m.group(1)}</strong>", escaped)
    escaped = _INLINE_CODE_RE.sub(lambda m: f"<code>{m.group(1)}</code>", escaped)
    return escaped


def _markdown_to_html(markdown_text: str) -> str:
    lines = markdown_text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    output: list[str] = []
    in_code = False
    code_lines: list[str] = []
    in_ul = False
    paragraph: list[str] = []

    def flush_paragraph() -> None:
        if paragraph:
            output.append("<p>" + "<br>\n".join(_inline_html(line) for line in paragraph) + "</p>")
            paragraph.clear()

    def close_list() -> None:
        nonlocal in_ul
        if in_ul:
            output.append("</ul>")
            in_ul = False

    for line in lines:
        stripped = line.strip()
        if stripped.startswith("```"):
            if in_code:
                output.append(
                    "<pre><code>"
                    + html.escape("\n".join(code_lines), quote=False)
                    + "</code></pre>"
                )
                code_lines.clear()
                in_code = False
            else:
                flush_paragraph()
                close_list()
                in_code = True
            continue
        if in_code:
            code_lines.append(line)
            continue
        heading = re.match(r"^(#{1,6})\s+(.*)$", stripped)
        if heading:
            flush_paragraph()
            close_list()
            level = len(heading.group(1))
            output.append(f"<h{level}>{_inline_html(heading.group(2))}</h{level}>")
            continue
        if not stripped:
            flush_paragraph()
            close_list()
            continue
        bullet = re.match(r"^-\s+(.*)$", stripped)
        if bullet:
            flush_paragraph()
            if not in_ul:
                output.append("<ul>")
                in_ul = True
            output.append(f"<li>{_inline_html(bullet.group(1))}</li>")
            continue
        if in_ul and line.startswith(("  ", "\t")):
            # Continuation/sub-bullet in the evidence rendering.
            if output and output[-1].endswith("</li>"):
                output[-1] = output[-1][:-5] + "<br>" + _inline_html(stripped) + "</li>"
            else:
                output.append(f"<li>{_inline_html(stripped)}</li>")
            continue
        close_list()
        paragraph.append(line)
    flush_paragraph()
    close_list()
    if in_code:
        output.append(
            "<pre><code>"
            + html.escape("\n".join(code_lines), quote=False)
            + "</code></pre>"
        )
    return "\n".join(output)


def _render_html(markdown_text: str, *, title: str) -> str:
    body = _markdown_to_html(markdown_text)
    safe_title = html.escape(title or "METIS Report", quote=True)
    return (
        "<!DOCTYPE html>\n"
        '<html lang="en">\n<head>\n<meta charset="utf-8">\n'
        f"<title>{safe_title}</title>\n"
        "<style>body{font-family:system-ui,-apple-system,sans-serif;max-width:960px;"
        "margin:2rem auto;padding:0 1rem;line-height:1.5;color:#0f172a}"
        "pre{background:#0f172a;color:#f8fafc;padding:1rem;overflow:auto;border-radius:6px}"
        "code{font-family:ui-monospace,SFMono-Regular,Menlo,monospace}"
        "h1,h2,h3{line-height:1.25}</style>\n"
        "</head>\n<body>\n"
        f"{body}\n"
        "</body>\n</html>\n"
    )


def _markdown_to_plain_lines(markdown_text: str) -> list[str]:
    result: list[str] = []
    for raw in markdown_text.splitlines():
        line = raw.strip()
        if line.startswith("```"):
            continue
        line = re.sub(r"^#{1,6}\s+", "", line)
        line = re.sub(r"^-\s+", "• ", line)
        line = line.replace("**", "")
        line = line.replace("`", "")
        line = line.replace("_", "")
        if not line:
            result.append("")
        else:
            while len(line) > 88:
                result.append(line[:88])
                line = "  " + line[88:]
            result.append(line)
    return result


def _pdf_escape(text: str) -> str:
    ascii_text = text.encode("ascii", "replace").decode("ascii")
    return ascii_text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _render_pdf(markdown_text: str, *, title: str) -> str:
    """Render a minimal, valid, deterministic PDF without external packages."""
    lines = [_pdf_escape(title or "METIS Report"), ""] + _markdown_to_plain_lines(markdown_text)
    page_lines: list[list[str]] = []
    per_page = 50
    for index in range(0, max(len(lines), 1), per_page):
        page_lines.append(lines[index : index + per_page])
    objects: list[str] = []

    def add_object(body: str) -> int:
        objects.append(body)
        return len(objects)

    catalog_id = add_object("")  # reserved
    pages_id = add_object("")  # reserved
    font_id = add_object(
        "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"
    )
    page_ids: list[int] = []
    for page in page_lines:
        stream_lines = ["BT", "/F1 10 Tf", "50 780 Td", "14 TL"]
        for line in page:
            stream_lines.append(f"({_pdf_escape(line)}) Tj T*")
        stream_lines.append("ET")
        stream = "\n".join(stream_lines)
        content_id = add_object(
            f"<< /Length {len(stream.encode('ascii'))} >>\nstream\n{stream}\nendstream"
        )
        page_id = add_object(
            f"<< /Type /Page /Parent {pages_id} 0 R "
            f"/MediaBox [0 0 612 792] "
            f"/Resources << /Font << /F1 {font_id} 0 R >> >> "
            f"/Contents {content_id} 0 R >>"
        )
        page_ids.append(page_id)
    objects[catalog_id - 1] = f"<< /Type /Catalog /Pages {pages_id} 0 R >>"
    kids = " ".join(f"{page_id} 0 R" for page_id in page_ids)
    objects[pages_id - 1] = f"<< /Type /Pages /Kids [{kids}] /Count {len(page_ids)} >>"

    pdf = "%PDF-1.4\n"
    offsets = [0]
    for index, body in enumerate(objects, start=1):
        offsets.append(len(pdf.encode("ascii")))
        pdf += f"{index} 0 obj\n{body}\nendobj\n"
    xref_offset = len(pdf.encode("ascii"))
    pdf += f"xref\n0 {len(objects) + 1}\n"
    pdf += "0000000000 65535 f \n"
    for offset in offsets[1:]:
        pdf += f"{offset:010d} 00000 n \n"
    pdf += (
        f"trailer\n<< /Size {len(objects) + 1} /Root {catalog_id} 0 R >>\n"
        f"startxref\n{xref_offset}\n%%EOF\n"
    )
    return pdf



def _actor_name(actor) -> str:
    return (
        actor.get_username()
        if actor is not None and getattr(actor, "is_authenticated", False)
        else "system"
    )


def _actor_email(actor, actor_name: str) -> str:
    if actor_name == "system":
        return "system@metis.local"
    return getattr(actor, "email", "") or f"{actor_name}@metis.local"


def _generate_report_snapshot(
    *,
    engagement,
    actor,
    template: str,
    title: str,
    git_service: GitStoreService,
    regenerated_from: Report | None = None,
) -> Report:
    template_data, template_provenance = _load_report_template(git_service, template)
    finding_items, evidence_items, source_hash, excluded_evidence = _collect_source(engagement)

    report_id = uuid.uuid4()
    now = timezone.now()
    generated_at = now.isoformat()
    actor_name = _actor_name(actor)
    clean_title = _clean_text(title) or f"{engagement.slug} – {template.title()} Report"
    if len(clean_title) > 300:
        clean_title = clean_title[:300]

    report_dir = f"engagements/{engagement.slug}/reports/{report_id}"
    report_path = f"{report_dir}/report.md"
    manifest_path = f"{report_dir}/manifest.json"
    html_path = f"{report_dir}/report.html"
    pdf_path = f"{report_dir}/report.pdf"

    base_metadata = {
        "report_id": str(report_id),
        "engagement_id": str(engagement.id),
        "engagement_slug": engagement.slug,
        "title": clean_title,
        "template": template,
        "generated_at": generated_at,
        "generated_by": actor_name,
        "source_hash": source_hash,
        "finding_count": len(finding_items),
        "evidence_count": len(evidence_items),
        "excluded_evidence_count": len(excluded_evidence),
        "findings": finding_items,
        "evidence": evidence_items,
        "report_path": report_path,
        "manifest_path": manifest_path,
        "html_path": html_path,
        "pdf_path": pdf_path,
        "template_provenance": template_provenance,
        "regenerated_from": str(regenerated_from.id) if regenerated_from else None,
    }
    if regenerated_from is not None:
        diff = _diff_sources(
            report=regenerated_from,
            current_findings=finding_items,
            current_evidence=evidence_items,
            current_source_hash=source_hash,
        )
        base_metadata["regeneration_diff"] = diff

    findings_md = _render_findings(finding_items)
    evidence_md = _render_evidence(evidence_items)
    manifest_data = {
        "schema_version": 1,
        **base_metadata,
    }
    manifest_json = (
        json.dumps(manifest_data, indent=2, sort_keys=True, default=str) + "\n"
    )
    format_values = {
        "title": clean_title,
        "engagement_slug": engagement.slug,
        "template": template,
        "template_version": template_provenance["version"],
        "template_commit_hash": template_provenance["commit_hash"],
        "generated_at": generated_at,
        "generated_by": actor_name,
        "source_hash": source_hash,
        "git_commit_hash": "(stored in audit trail and SQLite metadata after commit)",
        "report_id": str(report_id),
        "finding_count": len(finding_items),
        "evidence_count": len(evidence_items),
        "manifest_path": manifest_path,
        "findings": findings_md,
        "evidence": evidence_md,
        "manifest": manifest_json.rstrip("\n"),
    }
    try:
        report_md = template_data["body"].format(**format_values)
    except (KeyError, IndexError, ValueError) as exc:
        raise ValidationError(
            {"template": f"Report template formatting failed: {type(exc).__name__}."}
        ) from exc

    report_html = _render_html(report_md, title=clean_title)
    report_pdf = _render_pdf(report_md, title=clean_title)
    manifest_sha256 = hashlib.sha256(manifest_json.encode("utf-8")).hexdigest()
    report_md_sha256 = hashlib.sha256(report_md.encode("utf-8")).hexdigest()
    html_sha256 = hashlib.sha256(report_html.encode("utf-8")).hexdigest()
    pdf_sha256 = hashlib.sha256(report_pdf.encode("ascii")).hexdigest()

    commit_message = (
        f"Generate {template.lower()} report for engagement {engagement.slug} "
        f"({report_id})"
    )
    git_result = git_service.write_multiple_files_and_commit(
        files=[
            (report_path, report_md),
            (manifest_path, manifest_json),
            (html_path, report_html),
            (pdf_path, report_pdf),
        ],
        commit_message=commit_message,
        author_name=actor_name,
        author_email=_actor_email(actor, actor_name),
    )

    metadata = {
        **base_metadata,
        "excluded_unsafe_evidence": excluded_evidence,
        "manifest_sha256": manifest_sha256,
        "report_sha256": report_md_sha256,
        "html_sha256": html_sha256,
        "pdf_sha256": pdf_sha256,
    }
    correlation_id = str(uuid.uuid4())
    with transaction.atomic():
        report = Report.objects.create(
            id=report_id,
            engagement=engagement,
            title=clean_title,
            template=template,
            template_version=template_provenance["version"],
            template_commit_hash=template_provenance["commit_hash"],
            template_path=template_provenance["path"],
            template_sha256=template_provenance["sha256"],
            status=Report.Status.GENERATED,
            generated_by=actor if getattr(actor, "is_authenticated", False) else None,
            generated_by_name=actor_name,
            regenerated_from=regenerated_from,
            git_commit_hash=git_result.commit_hash,
            git_path=report_path,
            manifest_path=manifest_path,
            html_path=html_path,
            html_sha256=html_sha256,
            pdf_path=pdf_path,
            pdf_sha256=pdf_sha256,
            sha256=report_md_sha256,
            manifest_sha256=manifest_sha256,
            finding_count=len(finding_items),
            evidence_count=len(evidence_items),
            source_hash=source_hash,
            metadata=metadata,
        )
        action = (
            EngagementAuditEvent.Action.REPORT_REGENERATED
            if regenerated_from is not None
            else EngagementAuditEvent.Action.REPORT_GENERATED
        )
        record_audit_event(
            engagement=engagement,
            actor=actor,
            action=action,
            target_type="report",
            target_id=str(report.id),
            summary=(
                f"Report regenerated: {clean_title}"
                if regenerated_from is not None
                else f"Report generated: {clean_title}"
            ),
            details={
                "report_id": str(report.id),
                "template": template,
                "template_version": template_provenance["version"],
                "template_commit_hash": template_provenance["commit_hash"],
                "template_path": template_provenance["path"],
                "finding_count": len(finding_items),
                "evidence_count": len(evidence_items),
                "excluded_evidence_count": len(excluded_evidence),
                "source_hash": source_hash,
                "sha256": report_md_sha256,
                "manifest_sha256": manifest_sha256,
                "html_sha256": html_sha256,
                "pdf_sha256": pdf_sha256,
                "git_commit_hash": git_result.commit_hash,
                "git_path": report_path,
                "manifest_path": manifest_path,
                "regenerated_from": str(regenerated_from.id) if regenerated_from else None,
            },
            rationale=(
                f"Regenerated {template} report snapshot from current confirmed findings and linked evidence."
                if regenerated_from is not None
                else f"Generated {template} report snapshot from confirmed findings and linked evidence."
            ),
            correlation_id=correlation_id,
        )
        record_event(
            engagement=engagement,
            event_type=(
                "report.regenerated"
                if regenerated_from is not None
                else "report.generated"
            ),
            actor=actor,
            payload={
                "report_id": str(report.id),
                "title": clean_title,
                "template": template,
                "template_version": template_provenance["version"],
                "finding_count": len(finding_items),
                "evidence_count": len(evidence_items),
                "excluded_evidence_count": len(excluded_evidence),
                "source_hash": source_hash,
                "git_commit_hash": git_result.commit_hash,
                "regenerated_from": str(regenerated_from.id) if regenerated_from else None,
            },
            correlation_id=correlation_id,
        )
    return report


def generate_report(
    *,
    engagement,
    actor,
    template: str = Report.Template.TECHNICAL,
    title: str = "",
    git_service: GitStoreService | None = None,
) -> Report:
    """Generate a report snapshot for an engagement and commit it to Git."""
    if not can_generate_reports(actor, engagement):
        raise PermissionDenied(
            "You do not have permission to generate reports for this engagement."
        )
    if template not in Report.Template.values:
        raise ValidationError({"template": "Unsupported report template."})
    git_service = git_service or GitStoreService()
    return _generate_report_snapshot(
        engagement=engagement,
        actor=actor,
        template=template,
        title=title,
        git_service=git_service,
    )


def regenerate_report(
    *,
    report: Report,
    actor,
    git_service: GitStoreService | None = None,
) -> Report:
    """Generate a new snapshot of an existing report from current findings."""
    engagement = report.engagement
    if not can_generate_reports(actor, engagement):
        raise PermissionDenied(
            "You do not have permission to regenerate reports for this engagement."
        )
    git_service = git_service or GitStoreService()
    return _generate_report_snapshot(
        engagement=engagement,
        actor=actor,
        template=report.template,
        title=report.title,
        git_service=git_service,
        regenerated_from=report,
    )


def _diff_item_sets(previous: list[dict], current: list[dict]) -> dict:
    previous_by_id = {item["id"]: item for item in previous}
    current_by_id = {item["id"]: item for item in current}
    added = [current_by_id[key] for key in sorted(current_by_id.keys() - previous_by_id.keys())]
    removed = [previous_by_id[key] for key in sorted(previous_by_id.keys() - current_by_id.keys())]
    changed = [
        {
            "id": key,
            "before": previous_by_id[key],
            "after": current_by_id[key],
        }
        for key in sorted(previous_by_id.keys() & current_by_id.keys())
        if previous_by_id[key] != current_by_id[key]
    ]
    return {"added": added, "removed": removed, "changed": changed}


def _diff_sources(
    *,
    report: Report,
    current_findings: list[dict],
    current_evidence: list[dict],
    current_source_hash: str,
) -> dict:
    previous_findings = list((report.metadata or {}).get("findings") or [])
    previous_evidence = list((report.metadata or {}).get("evidence") or [])
    findings_diff = _diff_item_sets(previous_findings, current_findings)
    evidence_diff = _diff_item_sets(previous_evidence, current_evidence)
    return {
        "report_id": str(report.id),
        "report_source_hash": report.source_hash,
        "current_source_hash": current_source_hash,
        "has_changes": current_source_hash != report.source_hash,
        "findings": findings_diff,
        "evidence": evidence_diff,
        "counts": {
            "findings_added": len(findings_diff["added"]),
            "findings_removed": len(findings_diff["removed"]),
            "findings_changed": len(findings_diff["changed"]),
            "evidence_added": len(evidence_diff["added"]),
            "evidence_removed": len(evidence_diff["removed"]),
            "evidence_changed": len(evidence_diff["changed"]),
        },
    }


def report_source_diff(report: Report) -> dict:
    """Compare a report's snapshot against current confirmed findings/evidence."""
    current_findings, current_evidence, current_source_hash, _excluded = _collect_source(
        report.engagement
    )
    return _diff_sources(
        report=report,
        current_findings=current_findings,
        current_evidence=current_evidence,
        current_source_hash=current_source_hash,
    )


def _lifecycle_audit(
    *,
    report: Report,
    actor,
    action: str,
    summary: str,
    details: dict,
    rationale: str,
    correlation_id: str,
) -> None:
    record_audit_event(
        engagement=report.engagement,
        actor=actor,
        action=action,
        target_type="report",
        target_id=str(report.id),
        summary=summary,
        details={
            "report_id": str(report.id),
            "status": report.status,
            "source_hash": report.source_hash,
            **details,
        },
        rationale=rationale,
        correlation_id=correlation_id,
    )


def submit_report_for_review(
    *, report: Report, actor, rationale: str = ""
) -> Report:
    engagement = report.engagement
    if not can_generate_reports(actor, engagement):
        raise PermissionDenied(
            "You do not have permission to submit reports for review."
        )
    if report.status not in (Report.Status.GENERATED, Report.Status.CHANGES_REQUESTED):
        raise ValidationError({"status": "Only generated or revised reports may be submitted for review."})
    correlation_id = str(uuid.uuid4())
    rationale = (rationale or "").strip()
    with transaction.atomic():
        locked = Report.objects.select_for_update().get(pk=report.pk)
        if locked.status not in (Report.Status.GENERATED, Report.Status.CHANGES_REQUESTED):
            raise ValidationError({"status": "Report status changed concurrently."})
        locked.status = Report.Status.IN_REVIEW
        locked.save(update_fields=["status", "updated_at"])
        _lifecycle_audit(
            report=locked,
            actor=actor,
            action=EngagementAuditEvent.Action.REPORT_SUBMITTED,
            summary=f"Report submitted for review: {locked.title}",
            details={"from_status": report.status},
            rationale=rationale or "Report submitted for human review.",
            correlation_id=correlation_id,
        )
        record_event(
            engagement=engagement,
            event_type="report.submitted",
            actor=actor,
            payload={
                "report_id": str(locked.id),
                "status": locked.status,
                "summary": f"Report {locked.id} submitted for review.",
            },
            correlation_id=correlation_id,
        )
    return locked


def review_report(
    *,
    report: Report,
    actor,
    decision: str,
    rationale: str = "",
) -> Report:
    engagement = report.engagement
    if not can_review_reports(actor, engagement):
        raise PermissionDenied("You do not have permission to review reports.")
    if report.status != Report.Status.IN_REVIEW:
        raise ValidationError({"status": "Only reports in review may be reviewed."})
    if decision not in ("APPROVE", "REQUEST_CHANGES", "REJECT"):
        raise ValidationError({"decision": "Unsupported review decision."})
    rationale = (rationale or "").strip()
    if decision != "APPROVE" and not rationale:
        raise ValidationError(
            {"rationale": "A rationale is required for requested changes or rejection."}
        )
    new_status = {
        "APPROVE": Report.Status.APPROVED,
        "REQUEST_CHANGES": Report.Status.CHANGES_REQUESTED,
        "REJECT": Report.Status.REJECTED,
    }[decision]
    now = timezone.now()
    reviewer_name = _actor_name(actor)
    correlation_id = str(uuid.uuid4())
    with transaction.atomic():
        locked = Report.objects.select_for_update().get(pk=report.pk)
        if locked.status != Report.Status.IN_REVIEW:
            raise ValidationError({"status": "Report was already reviewed by another actor."})
        locked.status = new_status
        locked.reviewed_by = actor if getattr(actor, "is_authenticated", False) else None
        locked.reviewed_by_name = reviewer_name
        locked.reviewed_at = now
        locked.review_rationale = rationale
        locked.save(
            update_fields=[
                "status",
                "reviewed_by",
                "reviewed_by_name",
                "reviewed_at",
                "review_rationale",
                "updated_at",
            ]
        )
        _lifecycle_audit(
            report=locked,
            actor=actor,
            action=EngagementAuditEvent.Action.REPORT_REVIEWED,
            summary=f"Report reviewed ({decision.lower()}): {locked.title}",
            details={"decision": decision, "reviewed_by": reviewer_name},
            rationale=rationale or "Report approved for release.",
            correlation_id=correlation_id,
        )
        record_event(
            engagement=engagement,
            event_type="report.reviewed",
            actor=actor,
            payload={
                "report_id": str(locked.id),
                "status": locked.status,
                "decision": decision,
                "summary": f"Report {locked.id} reviewed: {decision}.",
            },
            correlation_id=correlation_id,
        )
    return locked


def release_report(
    *,
    report: Report,
    actor,
    rationale: str = "",
) -> Report:
    engagement = report.engagement
    if not can_release_reports(actor, engagement):
        raise PermissionDenied("You do not have permission to release reports.")
    if report.status != Report.Status.APPROVED:
        raise ValidationError(
            {"status": "Only approved reports may be explicitly released."}
        )
    rationale = (rationale or "").strip()
    now = timezone.now()
    actor_name = _actor_name(actor)
    correlation_id = str(uuid.uuid4())
    with transaction.atomic():
        locked = Report.objects.select_for_update().get(pk=report.pk)
        if locked.status != Report.Status.APPROVED:
            raise ValidationError({"status": "Report was already released or changed."})
        locked.status = Report.Status.RELEASED
        locked.released_by = actor if getattr(actor, "is_authenticated", False) else None
        locked.released_by_name = actor_name
        locked.released_at = now
        locked.release_rationale = rationale
        locked.save(
            update_fields=[
                "status",
                "released_by",
                "released_by_name",
                "released_at",
                "release_rationale",
                "updated_at",
            ]
        )
        _lifecycle_audit(
            report=locked,
            actor=actor,
            action=EngagementAuditEvent.Action.REPORT_RELEASED,
            summary=f"Report released: {locked.title}",
            details={"released_by": actor_name, "git_commit_hash": locked.git_commit_hash},
            rationale=rationale or "Report explicitly released for distribution.",
            correlation_id=correlation_id,
        )
        record_event(
            engagement=engagement,
            event_type="report.released",
            actor=actor,
            payload={
                "report_id": str(locked.id),
                "status": locked.status,
                "summary": f"Report {locked.id} released.",
            },
            correlation_id=correlation_id,
        )
    return locked
