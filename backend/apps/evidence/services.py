"""Evidence creation, derived artifacts, and integrity verification services."""

import hashlib
import re
import uuid

from apps.engagements.audit import record_audit_event
from apps.engagements.models import EngagementAuditEvent
from apps.events.services import record_event
from django.db import transaction
from django.db.models import Q
from django.utils import timezone
from rest_framework.exceptions import ValidationError

from .models import (
    EvidenceArtifact,
    EvidenceLegalHold,
    EvidencePurgeJob,
    EvidencePurgeRequest,
    EvidenceScanFinding,
)
from .redaction import redact_bytes
from .storage import (
    EvidenceStorageError,
    LocalEvidenceStorage,
)

_MEDIA_TYPE_RE = re.compile(
    r"^[a-z0-9][a-z0-9!#$&^_.+-]{0,126}/[a-z0-9][a-z0-9!#$&^_.+-]{0,126}"
    r"(\s*;\s*[A-Za-z0-9!#$&^_.+-]+=[^;\s]+)*$"
)


def validate_media_type(media_type: str) -> str:
    if not isinstance(media_type, str) or not _MEDIA_TYPE_RE.fullmatch(media_type):
        raise ValidationError(
            {"media_type": "Media type must be a valid type/subtype (e.g. text/plain; charset=utf-8)."}
        )
    return media_type


def _validate_choice(value: str, choices, field: str) -> str:
    if value not in choices:
        raise ValidationError({field: f"Invalid {field} '{value}'."})
    return value


def create_evidence_artifact(
    *,
    engagement,
    data: bytes | None = None,
    text: str | None = None,
    media_type: str = "application/octet-stream",
    artifact_type: str = EvidenceArtifact.ArtifactType.OTHER,
    classification: str = EvidenceArtifact.Classification.INTERNAL,
    redaction_status: str | None = None,
    provenance: dict | None = None,
    captured_by=None,
    capture_source: str = EvidenceArtifact.CaptureSource.HUMAN,
    tool_invocation=None,
    tool_id: str = "",
    tool_version: str = "",
    agent_run_id=None,
    task_id=None,
    finding_id=None,
    endpoint_id=None,
    target_id=None,
    derived_from: EvidenceArtifact | None = None,
    derivation_reason: str = "",
    evidence_id: str | uuid.UUID | None = None,
    storage: LocalEvidenceStorage | None = None,
) -> EvidenceArtifact:
    if (data is None) == (text is None):
        raise ValidationError("Provide exactly one of 'data' or 'text'.")
    if text is not None:
        data = text.encode("utf-8")

    validate_media_type(media_type)
    _validate_choice(artifact_type, EvidenceArtifact.ArtifactType.values, "artifact_type")
    _validate_choice(
        classification, EvidenceArtifact.Classification.values, "classification"
    )
    _validate_choice(capture_source, EvidenceArtifact.CaptureSource.values, "capture_source")

    if derived_from is not None:
        if derived_from.engagement_id != engagement.id:
            raise ValidationError(
                {"derived_from": "Derived artifacts must belong to the same engagement."}
            )
        if not derivation_reason.strip():
            raise ValidationError(
                {"derivation_reason": "Derived artifacts require a derivation reason."}
            )
        if redaction_status is None:
            redaction_status = EvidenceArtifact.RedactionStatus.REDACTED
    else:
        if derivation_reason.strip():
            raise ValidationError(
                {"derivation_reason": "Only derived artifacts may set a derivation reason."}
            )
        if redaction_status is None:
            redaction_status = EvidenceArtifact.RedactionStatus.ORIGINAL

    _validate_choice(
        redaction_status, EvidenceArtifact.RedactionStatus.values, "redaction_status"
    )
    if provenance is None:
        provenance = {}
    if not isinstance(provenance, dict):
        raise ValidationError({"provenance": "Provenance must be a JSON object."})

    artifact_id = (
        evidence_id
        if isinstance(evidence_id, uuid.UUID)
        else uuid.UUID(str(evidence_id))
        if evidence_id
        else uuid.uuid4()
    )
    storage = storage or LocalEvidenceStorage()
    stored = storage.save_bytes(
        engagement_slug=engagement.slug,
        data=data,
        media_type=media_type,
        evidence_id=str(artifact_id),
    )

    def _validate_existing_link(model, value, field_name):
        """Reject references to records that exist in another engagement.

        Nonexistent IDs remain accepted for forward-compatible artifact
        ingestion, but an existing record must match the artifact's
        engagement (AGENTS.md §7.3, §8.4).
        """
        if value is None:
            return None
        try:
            value_uuid = value if isinstance(value, uuid.UUID) else uuid.UUID(str(value))
        except (ValueError, TypeError, AttributeError) as exc:
            raise ValidationError({field_name: "Must be a valid UUID."}) from exc
        record = model.objects.filter(pk=value_uuid).first()
        if record is not None and getattr(record, "engagement_id", None) != engagement.id:
            raise ValidationError(
                {field_name: "Linked record must belong to the same engagement."}
            )
        return value_uuid

    from apps.tasks.models import Task

    task_id = _validate_existing_link(Task, task_id, "task_id")
    finding_id = _validate_existing_link(EvidenceArtifact._meta.apps.get_model("findings", "Finding"), finding_id, "finding_id")
    endpoint_id = _validate_existing_link(
        EvidenceArtifact._meta.apps.get_model("targets", "Endpoint"), endpoint_id, "endpoint_id"
    )
    target_id = _validate_existing_link(
        EvidenceArtifact._meta.apps.get_model("targets", "Target"), target_id, "target_id"
    )

    artifact = EvidenceArtifact(
        id=artifact_id,
        engagement=engagement,
        artifact_type=artifact_type,
        media_type=media_type,
        storage_ref=stored.storage_ref,
        sha256=stored.sha256,
        size_bytes=stored.size_bytes,
        classification=classification,
        redaction_status=redaction_status,
        provenance=provenance,
        captured_by=captured_by,
        capture_source=capture_source,
        tool_invocation=tool_invocation,
        tool_id=tool_id,
        tool_version=tool_version,
        agent_run_id=agent_run_id,
        task_id=task_id,
        finding_id=finding_id,
        endpoint_id=endpoint_id,
        target_id=target_id,
        derived_from=derived_from,
        derivation_reason=derivation_reason,
    )
    is_derived = derived_from is not None
    correlation_id = str(uuid.uuid4())
    summary = (
        f"Derived evidence artifact {artifact.id} from {derived_from.id}."
        if is_derived
        else f"Captured evidence artifact {artifact.id}."
    )
    details = {
        "artifact_id": str(artifact.id),
        "artifact_type": artifact_type,
        "media_type": media_type,
        "sha256": stored.sha256,
        "size_bytes": stored.size_bytes,
        "classification": classification,
        "redaction_status": redaction_status,
        "capture_source": capture_source,
        "derived_from": str(derived_from.id) if is_derived else None,
        "derivation_reason": derivation_reason,
        "tool_id": tool_id,
        "tool_version": tool_version,
        "task_id": str(task_id) if task_id else None,
        "finding_id": str(finding_id) if finding_id else None,
        "endpoint_id": str(endpoint_id) if endpoint_id else None,
        "target_id": str(target_id) if target_id else None,
    }

    def optional_uuid(value):
        if not value:
            return None
        if isinstance(value, uuid.UUID):
            return value
        try:
            return uuid.UUID(str(value))
        except (ValueError, TypeError, AttributeError):
            return None

    def _policy() -> dict:
        return getattr(engagement, "evidence_policy", None) or {}

    def _scan_artifact_record(record: EvidenceArtifact) -> list[EvidenceScanFinding]:
        policy = _policy()
        if not policy.get("scan_on_capture", True):
            record.scan_status = EvidenceArtifact.ScanStatus.NOT_SCANNED
            record.save(update_fields=["scan_status"])
            return []
        scan_result = redact_bytes(data, media_type, policy)
        findings = scan_result["findings"]
        created: list[EvidenceScanFinding] = []
        for item in findings:
            created.append(
                EvidenceScanFinding(
                    engagement=engagement,
                    artifact=record,
                    category=item["category"],
                    rule_name=item["rule_name"],
                    severity=item["severity"],
                    status=EvidenceScanFinding.Status.OPEN,
                    preview=item["preview"],
                    match_sha256=item["match_sha256"],
                    suggested_replacement=item["suggested_replacement"],
                )
            )
        if created:
            EvidenceScanFinding.objects.bulk_create(created)
        record.scan_status = (
            EvidenceArtifact.ScanStatus.FLAGGED
            if created
            else EvidenceArtifact.ScanStatus.CLEAN
        )
        record.requires_review = bool(created)
        record.save(update_fields=["scan_status", "requires_review"])
        return created

    with transaction.atomic():
        artifact.save()
        scan_findings = _scan_artifact_record(artifact)
        details["scan_status"] = artifact.scan_status
        details["requires_review"] = artifact.requires_review
        details["sensitive_finding_count"] = len(scan_findings)
        record_audit_event(
            engagement=engagement,
            actor=captured_by,
            action=(
                EngagementAuditEvent.Action.EVIDENCE_DERIVED
                if is_derived
                else EngagementAuditEvent.Action.EVIDENCE_CAPTURED
            ),
            target_type="evidence",
            target_id=str(artifact.id),
            summary=summary,
            details=details,
            rationale=derivation_reason,
            correlation_id=correlation_id,
        )
        record_event(
            engagement=engagement,
            event_type="evidence.derived" if is_derived else "evidence.captured",
            actor=captured_by,
            payload={
                **details,
                "evidence_id": str(artifact.id),
                "summary": summary,
            },
            correlation_id=correlation_id,
            task_id=optional_uuid(task_id),
            finding_id=optional_uuid(finding_id),
            agent_run_id=optional_uuid(agent_run_id),
        )
    return artifact


def create_tool_output_artifact(
    *,
    engagement,
    invocation,
    stream: str,
    content: str,
    task_id=None,
    finding_id=None,
    endpoint_id=None,
    target_id=None,
    agent_run_id=None,
    parser_version: str = "",
    storage: LocalEvidenceStorage | None = None,
) -> EvidenceArtifact:
    """Capture stdout/stderr from a tool invocation as original evidence."""
    if stream not in ("stdout", "stderr"):
        raise ValueError(f"Unsupported tool output stream: {stream}")
    return create_evidence_artifact(
        engagement=engagement,
        text=content,
        media_type="text/plain; charset=utf-8",
        artifact_type=EvidenceArtifact.ArtifactType.TOOL_OUTPUT,
        classification=EvidenceArtifact.Classification.INTERNAL,
        redaction_status=EvidenceArtifact.RedactionStatus.ORIGINAL,
        provenance={
            "capture": "tool_execution",
            "stream": stream,
            "invocation_id": str(invocation.id),
            "tool_id": invocation.tool_id,
            "tool_version": invocation.tool_version,
            "catalog_commit_hash": invocation.catalog_commit_hash,
            "execution_isolation": getattr(invocation, "isolation_mode", ""),
            "parser_version": parser_version,
        },
        capture_source=EvidenceArtifact.CaptureSource.TOOL,
        tool_invocation=invocation,
        tool_id=invocation.tool_id,
        tool_version=invocation.tool_version,
        task_id=task_id,
        finding_id=finding_id,
        endpoint_id=endpoint_id,
        target_id=target_id,
        agent_run_id=agent_run_id,
        storage=storage,
    )


def create_agent_output_artifact(
    *,
    engagement,
    agent_run_id,
    content: str,
    stream_label: str = "output",
    captured_by=None,
    task_id=None,
    finding_id=None,
    endpoint_id=None,
    target_id=None,
    storage: LocalEvidenceStorage | None = None,
) -> EvidenceArtifact:
    """Capture agent-run output as original evidence linked to the agent run ID."""
    return create_evidence_artifact(
        engagement=engagement,
        text=content,
        media_type="text/plain; charset=utf-8",
        artifact_type=EvidenceArtifact.ArtifactType.LOG,
        provenance={
            "capture": "agent_run",
            "stream": stream_label,
            "agent_run_id": str(agent_run_id),
        },
        captured_by=captured_by,
        capture_source=EvidenceArtifact.CaptureSource.AGENT,
        agent_run_id=agent_run_id,
        task_id=task_id,
        finding_id=finding_id,
        endpoint_id=endpoint_id,
        target_id=target_id,
        storage=storage,
    )


def _result(
    artifact: EvidenceArtifact,
    *,
    valid: bool,
    actual_sha256: str | None,
    actual_size: int | None,
    reason: str,
    checked_at,
) -> dict:
    return {
        "valid": valid,
        "expected_sha256": artifact.sha256,
        "actual_sha256": actual_sha256,
        "expected_size": artifact.size_bytes,
        "actual_size": actual_size,
        "reason": reason,
        "checked_at": checked_at.isoformat(),
        "last_verified_at": (
            artifact.last_verified_at.isoformat() if artifact.last_verified_at else None
        ),
    }


def _verify_content(artifact: EvidenceArtifact, storage: LocalEvidenceStorage, content: bytes) -> dict:
    checked_at = timezone.now()
    actual_sha256 = hashlib.sha256(content).hexdigest()
    actual_size = len(content)
    reasons = []
    if actual_sha256 != artifact.sha256:
        reasons.append(
            f"SHA-256 mismatch: expected {artifact.sha256}, got {actual_sha256}."
        )
    if actual_size != artifact.size_bytes:
        reasons.append(
            f"Size mismatch: expected {artifact.size_bytes}, got {actual_size}."
        )
    valid = not reasons
    if valid:
        artifact.last_verified_at = checked_at
        artifact.save(update_fields=["last_verified_at"])
        reason = ""
    else:
        reason = " ".join(reasons)
    return _result(
        artifact,
        valid=valid,
        actual_sha256=actual_sha256,
        actual_size=actual_size,
        reason=reason,
        checked_at=checked_at,
    )


def _failure_result(
    artifact: EvidenceArtifact, reason: str, checked_at
) -> dict:
    return _result(
        artifact,
        valid=False,
        actual_sha256=None,
        actual_size=None,
        reason=reason,
        checked_at=checked_at,
    )


def verify_artifact_integrity(
    artifact: EvidenceArtifact, *, storage: LocalEvidenceStorage | None = None
) -> dict:
    """Re-read stored bytes and verify SHA-256/size; record successful checks."""
    storage = storage or LocalEvidenceStorage()
    checked_at = timezone.now()
    if artifact.purged_at is not None:
        return _failure_result(artifact, "Evidence artifact has been purged.", checked_at)
    try:
        content = storage.read_bytes(artifact.storage_ref)
    except (FileNotFoundError, EvidenceStorageError) as exc:
        return _failure_result(artifact, str(exc), checked_at)
    return _verify_content(artifact, storage, content)


def load_verified_content(
    artifact: EvidenceArtifact, *, storage: LocalEvidenceStorage | None = None
) -> tuple[bytes | None, dict]:
    """Return bytes only when integrity verification succeeds."""
    storage = storage or LocalEvidenceStorage()
    checked_at = timezone.now()
    try:
        content = storage.read_bytes(artifact.storage_ref)
    except (FileNotFoundError, EvidenceStorageError) as exc:
        return None, _failure_result(artifact, str(exc), checked_at)
    result = _verify_content(artifact, storage, content)
    if not result["valid"]:
        return None, result
    return content, result



# ---------------------------------------------------------------------------
# Redaction, review queue, retention, legal hold, and controlled purge (#55)
# ---------------------------------------------------------------------------

def evidence_policy_for(engagement) -> dict:
    return getattr(engagement, "evidence_policy", None) or {}


def _actor_username(actor) -> str:
    if actor is not None and getattr(actor, "is_authenticated", False):
        return actor.get_username()
    return "system"


def redact_artifact_content(
    artifact: EvidenceArtifact,
    *,
    storage: LocalEvidenceStorage | None = None,
    policy: dict | None = None,
) -> tuple[bytes | None, dict]:
    """Resolve default safe content for an artifact.

    Returns redacted bytes for originals flagged/restricted when policy requires
    redaction, preferring an existing REDACTED derivative. Never returns raw
    original content unless explicitly requested through an audited path.
    """
    if artifact.purged_at is not None:
        return None, {"valid": False, "reason": "Evidence artifact has been purged."}
    policy = policy if policy is not None else evidence_policy_for(artifact.engagement)
    storage = storage or LocalEvidenceStorage()
    requires_redaction = bool(policy.get("require_redaction_by_default", True))
    flagged = (
        artifact.requires_review
        or artifact.scan_status == EvidenceArtifact.ScanStatus.FLAGGED
    )
    if requires_redaction and (
        flagged
        or artifact.redaction_status not in (
            EvidenceArtifact.RedactionStatus.REDACTED,
            EvidenceArtifact.RedactionStatus.NOT_REQUIRED,
        )
    ):
        derivative = (
            artifact.derived_artifacts.filter(
                redaction_status=EvidenceArtifact.RedactionStatus.REDACTED,
                purged_at__isnull=True,
            )
            .order_by("-created_at")
            .first()
        )
        if derivative is not None:
            derivative_content, result = load_verified_content(derivative, storage=storage)
            if derivative_content is not None:
                return derivative_content, {
                    **result,
                    "redacted": True,
                    "redacted_by": "derivative",
                    "derivative_id": str(derivative.id),
                }
        content, result = load_verified_content(artifact, storage=storage)
        if content is None:
            return None, result
        redacted = redact_bytes(content, artifact.media_type, policy)
        return redacted["redacted_bytes"], {
            **result,
            "redacted": True,
            "redacted_by": "dynamic",
            "derivative_id": None,
            "redaction_changed": redacted["changed"],
        }
    content, result = load_verified_content(artifact, storage=storage)
    if content is None:
        return None, result
    return content, {
        **result,
        "redacted": artifact.redaction_status
        == EvidenceArtifact.RedactionStatus.REDACTED,
        "redacted_by": "artifact",
        "derivative_id": str(artifact.id),
    }


def create_redacted_derivative(
    *,
    artifact: EvidenceArtifact,
    actor=None,
    derivation_reason: str = "",
    storage: LocalEvidenceStorage | None = None,
) -> EvidenceArtifact:
    """Create a new immutable redacted derivative; original bytes untouched."""
    if artifact.purged_at is not None:
        raise ValidationError({"detail": "Purged evidence cannot be redacted."})
    flagged = (
        artifact.requires_review
        or artifact.scan_status == EvidenceArtifact.ScanStatus.FLAGGED
    )
    if artifact.redaction_status == EvidenceArtifact.RedactionStatus.REDACTED and not flagged:
        raise ValidationError({"detail": "Artifact is already redacted."})
    if (
        artifact.redaction_status == EvidenceArtifact.RedactionStatus.NOT_REQUIRED
        and not flagged
    ):
        raise ValidationError(
            {"detail": "Artifact does not require redaction."}
        )
    storage = storage or LocalEvidenceStorage()
    content, _verification = load_verified_content(artifact, storage=storage)
    if content is None:
        raise ValidationError(
            {"detail": "Evidence failed integrity verification; redaction aborted."}
        )
    policy = evidence_policy_for(artifact.engagement)
    scan = redact_bytes(content, artifact.media_type, policy)
    reason = derivation_reason.strip() or (
        "Generated redacted derivative under engagement evidence policy."
    )
    provenance = {
        "redaction": {
            "source_artifact_id": str(artifact.id),
            "source_sha256": artifact.sha256,
            "derivation_reason": reason,
            "redacted_by": _actor_username(actor),
            "redaction_version": 1,
            "changed": scan["changed"],
            "matched_rules": sorted(
                {item["rule_name"] for item in scan["findings"]}
            ),
            "finding_count": len(scan["findings"]),
        }
    }
    derived = create_evidence_artifact(
        engagement=artifact.engagement,
        data=scan["redacted_bytes"],
        media_type=artifact.media_type,
        artifact_type=artifact.artifact_type,
        classification=artifact.classification,
        redaction_status=EvidenceArtifact.RedactionStatus.REDACTED,
        provenance=provenance,
        captured_by=actor if getattr(actor, "is_authenticated", False) else None,
        capture_source=EvidenceArtifact.CaptureSource.SYSTEM,
        agent_run_id=artifact.agent_run_id,
        task_id=artifact.task_id,
        finding_id=artifact.finding_id,
        endpoint_id=artifact.endpoint_id,
        target_id=artifact.target_id,
        derived_from=artifact,
        derivation_reason=reason,
        storage=storage,
    )
    now = timezone.now()
    open_findings = list(
        artifact.scan_findings.filter(status=EvidenceScanFinding.Status.OPEN)
    )
    if open_findings:
        for finding in open_findings:
            finding.status = EvidenceScanFinding.Status.REDACTED
            finding.review_note = f"Redacted in derivative {derived.id}."
            finding.reviewed_by = (
                actor if getattr(actor, "is_authenticated", False) else None
            )
            finding.reviewed_at = now
            finding.save(
                update_fields=[
                    "status",
                    "review_note",
                    "reviewed_by",
                    "reviewed_at",
                    "updated_at",
                ]
            )
    artifact.requires_review = artifact.scan_findings.filter(
        status=EvidenceScanFinding.Status.OPEN
    ).exists()
    if not artifact.requires_review:
        artifact.save(update_fields=["requires_review"])
    correlation_id = str(uuid.uuid4())
    record_audit_event(
        engagement=artifact.engagement,
        actor=actor,
        action=EngagementAuditEvent.Action.EVIDENCE_REDACTED,
        target_type="evidence",
        target_id=str(artifact.id),
        summary=f"Created redacted derivative {derived.id} for evidence {artifact.id}.",
        details={
            "artifact_id": str(artifact.id),
            "derivative_id": str(derived.id),
            "source_sha256": artifact.sha256,
            "derivative_sha256": derived.sha256,
            "changed": scan["changed"],
            "finding_count": len(scan["findings"]),
            "matched_rules": sorted({item["rule_name"] for item in scan["findings"]}),
        },
        rationale=reason,
        correlation_id=correlation_id,
    )
    record_event(
        engagement=artifact.engagement,
        event_type="evidence.redacted",
        actor=actor,
        payload={
            "evidence_id": str(artifact.id),
            "derivative_id": str(derived.id),
            "summary": f"Created redacted derivative for evidence {artifact.id}.",
        },
        correlation_id=correlation_id,
        task_id=artifact.task_id,
        finding_id=artifact.finding_id,
        agent_run_id=artifact.agent_run_id,
    )
    return derived


def review_artifact_findings(
    *,
    artifact: EvidenceArtifact,
    actor=None,
    decision: str,
    rationale: str = "",
) -> EvidenceArtifact:
    """Review/resolve open scan findings for an artifact."""
    allowed = {
        "ACKNOWLEDGED": EvidenceScanFinding.Status.ACKNOWLEDGED,
        "FALSE_POSITIVE": EvidenceScanFinding.Status.FALSE_POSITIVE,
        "ACCEPTED": EvidenceScanFinding.Status.ACCEPTED,
        "RESOLVED": EvidenceScanFinding.Status.RESOLVED,
    }
    if decision not in allowed and decision != "OPEN":
        raise ValidationError({"decision": "Unsupported review decision."})
    if decision in ("FALSE_POSITIVE", "ACCEPTED") and not (rationale or "").strip():
        raise ValidationError(
            {"rationale": "A rationale is required to dismiss or accept findings."}
        )
    target_status = allowed.get(decision, EvidenceScanFinding.Status.OPEN)
    now = timezone.now()
    correlation_id = str(uuid.uuid4())
    with transaction.atomic():
        findings = list(
            artifact.scan_findings.filter(status=EvidenceScanFinding.Status.OPEN)
        )
        for finding in findings:
            finding.status = target_status
            finding.review_note = (rationale or "").strip()
            finding.reviewed_by = (
                actor if getattr(actor, "is_authenticated", False) else None
            )
            finding.reviewed_at = now
            finding.save(
                update_fields=[
                    "status",
                    "review_note",
                    "reviewed_by",
                    "reviewed_at",
                    "updated_at",
                ]
            )
        artifact.requires_review = artifact.scan_findings.filter(
            status=EvidenceScanFinding.Status.OPEN
        ).exists()
        artifact.save(update_fields=["requires_review"])
        record_audit_event(
            engagement=artifact.engagement,
            actor=actor,
            action=EngagementAuditEvent.Action.EVIDENCE_REVIEWED,
            target_type="evidence",
            target_id=str(artifact.id),
            summary=f"Reviewed sensitive-data findings for evidence {artifact.id}: {decision}.",
            details={
                "artifact_id": str(artifact.id),
                "decision": decision,
                "finding_count": len(findings),
                "requires_review": artifact.requires_review,
            },
            rationale=(rationale or "").strip(),
            correlation_id=correlation_id,
        )
        record_event(
            engagement=artifact.engagement,
            event_type="evidence.reviewed",
            actor=actor,
            payload={
                "evidence_id": str(artifact.id),
                "decision": decision,
                "finding_count": len(findings),
                "requires_review": artifact.requires_review,
                "summary": f"Evidence {artifact.id} findings reviewed: {decision}.",
            },
            correlation_id=correlation_id,
            task_id=artifact.task_id,
            finding_id=artifact.finding_id,
            agent_run_id=artifact.agent_run_id,
        )
    return artifact


def rescan_artifact(
    artifact: EvidenceArtifact, *, storage: LocalEvidenceStorage | None = None
) -> list[EvidenceScanFinding]:
    if artifact.purged_at is not None:
        raise ValidationError({"detail": "Purged evidence cannot be scanned."})
    storage = storage or LocalEvidenceStorage()
    content, _verification = load_verified_content(artifact, storage=storage)
    if content is None:
        raise ValidationError({"detail": "Evidence failed integrity verification."})
    policy = evidence_policy_for(artifact.engagement)
    scan = redact_bytes(content, artifact.media_type, policy)
    artifact.scan_findings.filter(
        status__in=[
            EvidenceScanFinding.Status.OPEN,
            EvidenceScanFinding.Status.ACKNOWLEDGED,
        ]
    ).delete()
    created: list[EvidenceScanFinding] = []
    for item in scan["findings"]:
        created.append(
            EvidenceScanFinding.objects.create(
                engagement=artifact.engagement,
                artifact=artifact,
                category=item["category"],
                rule_name=item["rule_name"],
                severity=item["severity"],
                preview=item["preview"],
                match_sha256=item["match_sha256"],
                suggested_replacement=item["suggested_replacement"],
            )
        )
    artifact.scan_status = (
        EvidenceArtifact.ScanStatus.FLAGGED
        if created
        else EvidenceArtifact.ScanStatus.CLEAN
    )
    artifact.requires_review = bool(created)
    artifact.save(update_fields=["scan_status", "requires_review"])
    return created


def retention_days_for(engagement, classification: str) -> int:
    policy = evidence_policy_for(engagement)
    mapping = policy.get("retention_days_by_classification") or {}
    value = mapping.get(classification)
    if isinstance(value, int) and not isinstance(value, bool) and value > 0:
        return value
    defaults = {"PUBLIC": 365, "INTERNAL": 365, "SENSITIVE": 180, "RESTRICTED": 90}
    return defaults.get(classification, 365)


def retention_expires_at(artifact: EvidenceArtifact):
    from datetime import timedelta

    return artifact.created_at + timedelta(
        days=retention_days_for(artifact.engagement, artifact.classification)
    )


def is_retention_expired(artifact: EvidenceArtifact, *, now=None) -> bool:
    now = now or timezone.now()
    return retention_expires_at(artifact) <= now


def active_legal_hold(artifact: EvidenceArtifact) -> EvidenceLegalHold | None:
    from django.db.models import Q

    return (
        EvidenceLegalHold.objects.filter(
            Q(artifact=artifact) | Q(artifact__isnull=True),
            engagement=artifact.engagement,
            active=True,
        )
        .order_by("-placed_at")
        .first()
    )


def artifact_export_safe(artifact: EvidenceArtifact, *, policy: dict | None = None) -> tuple[bool, str]:
    if artifact.purged_at is not None:
        return True, "purged"
    policy = policy if policy is not None else evidence_policy_for(artifact.engagement)
    if artifact.classification == EvidenceArtifact.Classification.RESTRICTED:
        return False, "restricted classification"
    if artifact.requires_review or artifact.scan_status == EvidenceArtifact.ScanStatus.FLAGGED:
        return False, "sensitive-data review required"
    if policy.get("require_redaction_by_default", True) and artifact.redaction_status in (
        EvidenceArtifact.RedactionStatus.ORIGINAL,
        EvidenceArtifact.RedactionStatus.PENDING,
    ):
        return False, "unredacted original"
    return True, ""


def linked_artifact_ids_for_finding(finding) -> set[str]:
    """Return direct and traffic-bound evidence artifact IDs for a finding (#82)."""
    artifact_ids = {
        str(artifact_id)
        for artifact_id in EvidenceArtifact.objects.filter(
            engagement_id=finding.engagement_id,
            finding_id=finding.id,
            purged_at__isnull=True,
        ).values_list("id", flat=True)
    }
    from apps.traffic.models import TrafficFindingBinding

    bindings = TrafficFindingBinding.objects.filter(
        finding_id=finding.id, engagement_id=finding.engagement_id
    ).values_list(
        "exchange__request_evidence_id", "exchange__response_evidence_id"
    )
    for request_id, response_id in bindings:
        if request_id:
            artifact_ids.add(str(request_id))
        if response_id:
            artifact_ids.add(str(response_id))
    return artifact_ids


def unresolved_review_artifacts(
    *,
    engagement,
    artifact_ids: set[str] | list[str] | None = None,
) -> list[EvidenceArtifact]:
    """Evidence still requiring sensitive-data review or redaction resolution (#82)."""
    if artifact_ids is not None and not artifact_ids:
        return []
    queryset = EvidenceArtifact.objects.filter(
        engagement=engagement, purged_at__isnull=True
    )
    if artifact_ids is not None:
        queryset = queryset.filter(id__in=artifact_ids)
    return list(
        queryset.filter(
            Q(requires_review=True)
            | Q(scan_findings__status=EvidenceScanFinding.Status.OPEN)
        )
        .distinct()
        .prefetch_related("scan_findings")
        .order_by("created_at", "id")
    )


def place_legal_hold(
    *,
    engagement,
    artifact: EvidenceArtifact | None,
    actor,
    reason: str,
    reference: str = "",
) -> EvidenceLegalHold:
    reason = (reason or "").strip()
    if not reason:
        raise ValidationError({"reason": "A reason is required for a legal hold."})
    if artifact is not None and artifact.engagement_id != engagement.id:
        raise ValidationError({"artifact": "Artifact must belong to this engagement."})
    correlation_id = str(uuid.uuid4())
    with transaction.atomic():
        hold = EvidenceLegalHold.objects.create(
            engagement=engagement,
            artifact=artifact,
            reason=reason,
            reference=(reference or "").strip()[:200],
            active=True,
            placed_by=actor if getattr(actor, "is_authenticated", False) else None,
            placed_by_name=_actor_username(actor),
        )
        record_audit_event(
            engagement=engagement,
            actor=actor,
            action=EngagementAuditEvent.Action.EVIDENCE_LEGAL_HOLD_PLACED,
            target_type="evidence" if artifact is not None else "engagement",
            target_id=str(artifact.id) if artifact is not None else str(engagement.id),
            summary=(
                f"Placed legal hold on evidence {artifact.id}."
                if artifact is not None
                else "Placed engagement-wide legal hold on evidence."
            ),
            details={
                "legal_hold_id": str(hold.id),
                "artifact_id": str(artifact.id) if artifact is not None else None,
                "reference": hold.reference,
            },
            rationale=reason,
            correlation_id=correlation_id,
        )
        record_event(
            engagement=engagement,
            event_type="evidence.legal_hold.placed",
            actor=actor,
            payload={
                "legal_hold_id": str(hold.id),
                "artifact_id": str(artifact.id) if artifact is not None else None,
                "reference": hold.reference,
                "summary": "Legal hold placed; purge is blocked.",
            },
            correlation_id=correlation_id,
        )
    return hold


def release_legal_hold(
    *, hold: EvidenceLegalHold, actor, reason: str = ""
) -> EvidenceLegalHold:
    if not hold.active:
        raise ValidationError({"status": "Legal hold is already released."})
    correlation_id = str(uuid.uuid4())
    with transaction.atomic():
        hold.active = False
        hold.released_by = actor if getattr(actor, "is_authenticated", False) else None
        hold.released_by_name = _actor_username(actor)
        hold.released_at = timezone.now()
        hold.release_reason = (reason or "").strip()
        hold.save(
            update_fields=[
                "active",
                "released_by",
                "released_by_name",
                "released_at",
                "release_reason",
            ]
        )
        record_audit_event(
            engagement=hold.engagement,
            actor=actor,
            action=EngagementAuditEvent.Action.EVIDENCE_LEGAL_HOLD_RELEASED,
            target_type="evidence" if hold.artifact_id else "engagement",
            target_id=(
                str(hold.artifact_id) if hold.artifact_id else str(hold.engagement_id)
            ),
            summary=f"Released legal hold {hold.id}.",
            details={
                "legal_hold_id": str(hold.id),
                "artifact_id": str(hold.artifact_id) if hold.artifact_id else None,
            },
            rationale=(reason or "").strip(),
            correlation_id=correlation_id,
        )
        record_event(
            engagement=hold.engagement,
            event_type="evidence.legal_hold.released",
            actor=actor,
            payload={
                "legal_hold_id": str(hold.id),
                "artifact_id": str(hold.artifact_id) if hold.artifact_id else None,
                "summary": "Legal hold released.",
            },
            correlation_id=correlation_id,
        )
    return hold


class EvidencePurgeBlocked(Exception):
    """Raised when purge is blocked by legal hold, retention, or integrity."""


class EvidencePurgeApprovalRequired(Exception):
    def __init__(self, request: EvidencePurgeRequest, approval):
        super().__init__("Purge requires approval.")
        self.purge_request = request
        self.approval = approval


def _matching_approved_purge_approval(artifact: EvidenceArtifact):
    from apps.approvals.models import ApprovalRequest

    now = timezone.now()
    candidates = ApprovalRequest.objects.filter(
        engagement=artifact.engagement,
        action_type=ApprovalRequest.ActionType.EVIDENCE_PURGE,
        status=ApprovalRequest.Status.APPROVED,
        expires_at__gt=now,
    ).order_by("-created_at")
    for approval in candidates:
        action = approval.action or {}
        if (
            action.get("artifact_id") == str(artifact.id)
            and action.get("artifact_sha256") == artifact.sha256
        ):
            return approval
    return None


def _ensure_purge_request(
    *,
    artifact: EvidenceArtifact,
    actor,
    reason: str,
    approval=None,
    status: str | None = None,
) -> EvidencePurgeRequest:
    request = (
        artifact.purge_requests.filter(
            status__in=[
                EvidencePurgeRequest.Status.PENDING_APPROVAL,
                EvidencePurgeRequest.Status.APPROVED,
                EvidencePurgeRequest.Status.FAILED,
            ]
        )
        .order_by("-created_at")
        .first()
    )
    desired = status or (
        EvidencePurgeRequest.Status.APPROVED
        if approval is not None and approval.status == "APPROVED"
        else EvidencePurgeRequest.Status.PENDING_APPROVAL
    )
    if request is None:
        request = EvidencePurgeRequest.objects.create(
            engagement=artifact.engagement,
            artifact=artifact,
            status=desired,
            reason=reason,
            requested_by=actor if getattr(actor, "is_authenticated", False) else None,
            requested_by_name=_actor_username(actor),
            approval=approval,
            artifact_sha256=artifact.sha256,
        )
    else:
        changed = []
        if request.status != desired:
            request.status = desired
            changed.append("status")
        if reason and request.reason != reason:
            request.reason = reason
            changed.append("reason")
        if approval is not None and request.approval_id != approval.id:
            request.approval = approval
            changed.append("approval")
        if request.failure_reason:
            request.failure_reason = ""
            changed.append("failure_reason")
        if changed:
            request.save(update_fields=[*changed, "updated_at"])
    return request


def request_or_execute_purge(
    *,
    artifact: EvidenceArtifact,
    actor,
    reason: str = "",
    force: bool = False,
    approval=None,
    storage: LocalEvidenceStorage | None = None,
) -> tuple[EvidenceArtifact, EvidencePurgeRequest, object | None]:
    """Request or execute a controlled purge.

    Returns ``(artifact, purge_request, approval_or_None)``. When an approval
    is required and not yet granted, the artifact is unchanged and the pending
    approval is returned. Raises ``EvidencePurgeBlocked`` for legal hold,
    retention ineligibility, or integrity anomalies (fail closed).
    """
    if artifact.purged_at is not None:
        raise EvidencePurgeBlocked("Evidence artifact is already purged.")
    hold = active_legal_hold(artifact)
    if hold is not None:
        raise EvidencePurgeBlocked(
            f"Purge blocked by active legal hold {hold.id}."
        )
    if approval is None and not force and not is_retention_expired(artifact):
        raise EvidencePurgeBlocked(
            "Evidence is still within its retention period; explicit override is required."
        )
    reason_text = (reason or "").strip() or "Retention/purge request."
    policy = evidence_policy_for(artifact.engagement)
    requires_approval = bool(policy.get("purge_requires_approval", True)) or bool(force)
    approved = approval
    if approved is not None:
        from apps.approvals.models import ApprovalRequest

        if (
            approved.action_type
            != ApprovalRequest.ActionType.EVIDENCE_PURGE
            or approved.status
            != ApprovalRequest.Status.APPROVED
            or approved.expires_at <= timezone.now()
            or (approved.action or {}).get("artifact_id") != str(artifact.id)
            or (approved.action or {}).get("artifact_sha256") != artifact.sha256
        ):
            raise EvidencePurgeBlocked("Provided purge approval does not match this artifact.")
    if approved is None:
        approved = _matching_approved_purge_approval(artifact)

    if requires_approval and approved is None:
        # Fail closed on integrity anomalies before asking for approval.
        precheck_content, precheck = load_verified_content(
            artifact, storage=storage or LocalEvidenceStorage()
        )
        if precheck_content is None or not precheck.get("valid"):
            purge_request = _ensure_purge_request(
                artifact=artifact, actor=actor, reason=reason_text
            )
            return _execute_purge(
                artifact=artifact,
                purge_request=purge_request,
                actor=actor,
                reason=reason_text,
                approval=None,
                storage=storage,
            )
        from apps.approvals import services as approval_services

        purge_request = _ensure_purge_request(
            artifact=artifact, actor=actor, reason=reason_text
        )
        approval_request = approval_services.ensure_evidence_purge_approval(
            engagement=artifact.engagement,
            artifact=artifact,
            actor=actor,
            rationale=(
                f"Purge evidence {artifact.id} ({artifact.classification}, "
                f"sha256 {artifact.sha256[:12]}…): {reason_text}"
            ),
        )
        purge_request = _ensure_purge_request(
            artifact=artifact,
            actor=actor,
            reason=reason_text,
            approval=approval_request,
        )
        correlation_id = str(uuid.uuid4())
        record_audit_event(
            engagement=artifact.engagement,
            actor=actor,
            action=EngagementAuditEvent.Action.EVIDENCE_PURGE_REQUESTED,
            target_type="evidence",
            target_id=str(artifact.id),
            summary=f"Requested purge approval for evidence {artifact.id}.",
            details={
                "artifact_id": str(artifact.id),
                "artifact_sha256": artifact.sha256,
                "purge_request_id": str(purge_request.id),
                "approval_id": str(approval_request.id),
            },
            rationale=reason_text,
            correlation_id=correlation_id,
        )
        record_event(
            engagement=artifact.engagement,
            event_type="evidence.purge_requested",
            actor=actor,
            payload={
                "evidence_id": str(artifact.id),
                "purge_request_id": str(purge_request.id),
                "approval_id": str(approval_request.id),
                "summary": f"Purge requested for evidence {artifact.id}; awaiting approval.",
            },
            correlation_id=correlation_id,
        )
        return artifact, purge_request, approval_request

    if requires_approval and approved is None:
        raise EvidencePurgeBlocked("Purge approval is required.")

    purge_request = _ensure_purge_request(
        artifact=artifact,
        actor=actor,
        reason=reason_text,
        approval=approved,
        status=EvidencePurgeRequest.Status.APPROVED,
    )
    return _execute_purge(
        artifact=artifact,
        purge_request=purge_request,
        actor=actor,
        reason=reason_text,
        approval=approved,
        storage=storage,
    )


def _execute_purge(
    *,
    artifact: EvidenceArtifact,
    purge_request: EvidencePurgeRequest,
    actor,
    reason: str,
    approval=None,
    storage: LocalEvidenceStorage | None = None,
) -> tuple[EvidenceArtifact, EvidencePurgeRequest, object | None]:
    storage = storage or LocalEvidenceStorage()
    correlation_id = str(uuid.uuid4())
    checked_at = timezone.now()
    # Fail-closed integrity and manifest consistency checks before any delete.
    content, verification = load_verified_content(artifact, storage=storage)
    if content is None or not verification.get("valid"):
        failure_reason = verification.get("reason") or "integrity verification failed"
        job = EvidencePurgeJob.objects.create(
            request=purge_request,
            engagement=artifact.engagement,
            artifact=artifact,
            status=EvidencePurgeJob.Status.FAILED,
            verified_integrity=False,
            storage_deleted=False,
            error=failure_reason,
            details={"verification": verification},
            finished_at=timezone.now(),
        )
        purge_request.status = EvidencePurgeRequest.Status.FAILED
        purge_request.failure_reason = failure_reason
        purge_request.save(update_fields=["status", "failure_reason", "updated_at"])
        record_audit_event(
            engagement=artifact.engagement,
            actor=actor,
            action=EngagementAuditEvent.Action.EVIDENCE_PURGE_FAILED,
            target_type="evidence",
            target_id=str(artifact.id),
            summary=f"Purge failed closed for evidence {artifact.id}: {failure_reason}",
            details={
                "artifact_id": str(artifact.id),
                "purge_request_id": str(purge_request.id),
                "purge_job_id": str(job.id),
                "expected_sha256": artifact.sha256,
                "actual_sha256": verification.get("actual_sha256"),
                "reason": failure_reason,
            },
            rationale=reason,
            correlation_id=correlation_id,
        )
        record_event(
            engagement=artifact.engagement,
            event_type="evidence.purge_failed",
            actor=actor,
            payload={
                "evidence_id": str(artifact.id),
                "purge_request_id": str(purge_request.id),
                "reason": failure_reason,
                "summary": f"Purge failed closed for evidence {artifact.id}.",
            },
            correlation_id=correlation_id,
        )
        raise EvidencePurgeBlocked(
            f"Purge failed closed: evidence integrity verification failed ({failure_reason})."
        )

    if active_legal_hold(artifact) is not None:
        raise EvidencePurgeBlocked("Purge blocked by active legal hold.")
    if approval is not None and artifact.sha256 != approval_action_sha(approval, artifact):
        raise EvidencePurgeBlocked("Purge approval does not match artifact digest.")

    try:
        with transaction.atomic():
            locked = EvidenceArtifact.objects.select_for_update().get(pk=artifact.pk)
            if locked.purged_at is not None:
                raise EvidencePurgeBlocked("Evidence artifact is already purged.")
            if active_legal_hold(locked) is not None:
                raise EvidencePurgeBlocked("Purge blocked by active legal hold.")
            job = EvidencePurgeJob.objects.create(
                request=purge_request,
                engagement=locked.engagement,
                artifact=locked,
                status=EvidencePurgeJob.Status.RUNNING,
                verified_integrity=True,
                details={
                    "expected_sha256": locked.sha256,
                    "actual_sha256": verification.get("actual_sha256"),
                    "size_bytes": locked.size_bytes,
                },
            )
            storage.delete_bytes(locked.storage_ref, expected_sha256=locked.sha256)
            locked.purged_at = checked_at
            locked.purged_by_name = _actor_username(actor)
            locked.purge_reason = reason
            locked.requires_review = False
            locked.save(
                update_fields=[
                    "purged_at",
                    "purged_by_name",
                    "purge_reason",
                    "requires_review",
                ]
            )
            job.status = EvidencePurgeJob.Status.COMPLETED
            job.storage_deleted = True
            job.finished_at = timezone.now()
            job.save(update_fields=["status", "storage_deleted", "finished_at"])
            purge_request.status = EvidencePurgeRequest.Status.COMPLETED
            purge_request.failure_reason = ""
            purge_request.completed_at = job.finished_at
            purge_request.save(
                update_fields=["status", "failure_reason", "completed_at", "updated_at"]
            )
            record_audit_event(
                engagement=locked.engagement,
                actor=actor,
                action=EngagementAuditEvent.Action.EVIDENCE_PURGED,
                target_type="evidence",
                target_id=str(locked.id),
                summary=f"Purged evidence artifact {locked.id} after verification.",
                details={
                    "artifact_id": str(locked.id),
                    "artifact_sha256": locked.sha256,
                    "storage_ref": locked.storage_ref,
                    "size_bytes": locked.size_bytes,
                    "purge_request_id": str(purge_request.id),
                    "purge_job_id": str(job.id),
                    "approval_id": str(approval.id) if approval is not None else None,
                },
                rationale=reason,
                correlation_id=correlation_id,
            )
            record_event(
                engagement=locked.engagement,
                event_type="evidence.purged",
                actor=actor,
                payload={
                    "evidence_id": str(locked.id),
                    "artifact_sha256": locked.sha256,
                    "purge_request_id": str(purge_request.id),
                    "summary": f"Evidence {locked.id} purged.",
                },
                correlation_id=correlation_id,
            )
    except EvidencePurgeBlocked:
        raise
    except Exception as exc:
        failure_reason = f"{type(exc).__name__}: {exc}"[:500]
        EvidencePurgeJob.objects.create(
            request=purge_request,
            engagement=artifact.engagement,
            artifact=artifact,
            status=EvidencePurgeJob.Status.FAILED,
            verified_integrity=True,
            storage_deleted=False,
            error=failure_reason,
            finished_at=timezone.now(),
        )
        purge_request.status = EvidencePurgeRequest.Status.FAILED
        purge_request.failure_reason = failure_reason
        purge_request.save(update_fields=["status", "failure_reason", "updated_at"])
        record_audit_event(
            engagement=artifact.engagement,
            actor=actor,
            action=EngagementAuditEvent.Action.EVIDENCE_PURGE_FAILED,
            target_type="evidence",
            target_id=str(artifact.id),
            summary=f"Purge failed closed for evidence {artifact.id}.",
            details={
                "artifact_id": str(artifact.id),
                "purge_request_id": str(purge_request.id),
                "reason": failure_reason,
            },
            rationale=reason,
            correlation_id=correlation_id,
        )
        record_event(
            engagement=artifact.engagement,
            event_type="evidence.purge_failed",
            actor=actor,
            payload={
                "evidence_id": str(artifact.id),
                "purge_request_id": str(purge_request.id),
                "reason": failure_reason,
                "summary": f"Purge failed closed for evidence {artifact.id}.",
            },
            correlation_id=correlation_id,
        )
        raise EvidencePurgeBlocked(f"Purge failed closed: {failure_reason}") from exc
    artifact.refresh_from_db()
    purge_request.refresh_from_db()
    return artifact, purge_request, approval


def approval_action_sha(approval, artifact: EvidenceArtifact) -> str:
    if approval is None:
        return artifact.sha256
    action = getattr(approval, "action", None) or {}
    return str(action.get("artifact_sha256") or "")


def retention_summary(engagement, *, now=None) -> dict:
    now = now or timezone.now()
    policy = evidence_policy_for(engagement)
    artifacts = list(
        engagement.evidence_artifacts.filter(purged_at__isnull=True).order_by("created_at")
    )
    expired = []
    held = []
    for artifact in artifacts:
        hold = active_legal_hold(artifact)
        if is_retention_expired(artifact, now=now):
            if hold is not None:
                held.append(artifact)
            else:
                expired.append(artifact)
    return {
        "engagement_id": str(engagement.id),
        "policy": {
            "retention_days_by_classification": policy.get(
                "retention_days_by_classification", {}
            ),
            "purge_requires_approval": bool(
                policy.get("purge_requires_approval", True)
            ),
        },
        "checked_at": now.isoformat(),
        "expired_count": len(expired),
        "legal_hold_blocked_count": len(held),
        "expired_artifact_ids": [str(item.id) for item in expired],
        "legal_hold_blocked_artifact_ids": [str(item.id) for item in held],
    }


def run_retention_purge(
    *,
    engagement,
    actor,
    dry_run: bool = False,
    storage: LocalEvidenceStorage | None = None,
) -> dict:
    """Evaluate retention policy and request/execute purges for expired items."""
    now = timezone.now()
    summary = retention_summary(engagement, now=now)
    expired_ids = summary["expired_artifact_ids"]
    results = []
    if dry_run:
        return {
            **summary,
            "dry_run": True,
            "results": [
                {"artifact_id": artifact_id, "action": "WOULD_PURGE"}
                for artifact_id in expired_ids
            ],
        }
    for artifact_id in expired_ids:
        artifact = engagement.evidence_artifacts.get(pk=artifact_id)
        try:
            updated, purge_request, approval = request_or_execute_purge(
                artifact=artifact,
                actor=actor,
                reason="Retention period expired.",
                storage=storage,
            )
            if approval is not None and updated.purged_at is None:
                action = "PENDING_APPROVAL"
                results.append(
                    {
                        "artifact_id": str(artifact.id),
                        "action": action,
                        "purge_request_id": str(purge_request.id),
                        "approval_id": str(approval.id),
                    }
                )
            else:
                results.append(
                    {
                        "artifact_id": str(artifact.id),
                        "action": "PURGED",
                        "purge_request_id": str(purge_request.id),
                    }
                )
        except EvidencePurgeBlocked as exc:
            results.append(
                {
                    "artifact_id": str(artifact.id),
                    "action": "BLOCKED",
                    "reason": str(exc),
                }
            )
    return {
        **retention_summary(engagement),
        "dry_run": False,
        "results": results,
    }


def record_original_access(
    *,
    artifact: EvidenceArtifact,
    actor,
    reason: str,
) -> None:
    correlation_id = str(uuid.uuid4())
    record_audit_event(
        engagement=artifact.engagement,
        actor=actor,
        action=EngagementAuditEvent.Action.EVIDENCE_ORIGINAL_ACCESSED,
        target_type="evidence",
        target_id=str(artifact.id),
        summary=f"Explicit original evidence access for {artifact.id}.",
        details={
            "artifact_id": str(artifact.id),
            "artifact_sha256": artifact.sha256,
            "classification": artifact.classification,
            "redaction_status": artifact.redaction_status,
        },
        rationale=reason,
        correlation_id=correlation_id,
    )
    record_event(
        engagement=artifact.engagement,
        event_type="evidence.original_accessed",
        actor=actor,
        payload={
            "evidence_id": str(artifact.id),
            "classification": artifact.classification,
            "redaction_status": artifact.redaction_status,
            "summary": f"Original evidence {artifact.id} accessed with explicit authorization.",
        },
        correlation_id=correlation_id,
        task_id=artifact.task_id,
        finding_id=artifact.finding_id,
        agent_run_id=artifact.agent_run_id,
    )
