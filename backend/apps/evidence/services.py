"""Evidence creation, derived artifacts, and integrity verification services."""

import hashlib
import re
import uuid

from apps.engagements.audit import record_audit_event
from apps.engagements.models import EngagementAuditEvent
from apps.events.services import record_event
from django.db import transaction
from django.utils import timezone
from rest_framework.exceptions import ValidationError

from .models import EvidenceArtifact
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

    with transaction.atomic():
        artifact.save()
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
