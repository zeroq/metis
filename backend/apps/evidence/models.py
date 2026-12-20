import uuid

from django.conf import settings
from django.db import models


class EvidenceArtifact(models.Model):
    """Attributable, integrity-checkable evidence metadata (AGENTS.md §7.3).

    Raw bytes live in the configured evidence store; this model records the
    stable ID, storage reference, SHA-256 digest, provenance, classification,
    and relationships. Originals are never modified in place.
    """

    class ArtifactType(models.TextChoices):
        TOOL_OUTPUT = "TOOL_OUTPUT", "Tool output"
        HTTP_RESPONSE = "HTTP_RESPONSE", "HTTP response"
        SCREENSHOT = "SCREENSHOT", "Screenshot"
        LOG = "LOG", "Log"
        POC = "POC", "Proof of concept"
        OTHER = "OTHER", "Other"

    class Classification(models.TextChoices):
        PUBLIC = "PUBLIC", "Public"
        INTERNAL = "INTERNAL", "Internal"
        SENSITIVE = "SENSITIVE", "Sensitive"
        RESTRICTED = "RESTRICTED", "Restricted"

    class RedactionStatus(models.TextChoices):
        ORIGINAL = "ORIGINAL", "Original (unredacted)"
        NOT_REQUIRED = "NOT_REQUIRED", "Redaction not required"
        PENDING = "PENDING", "Redaction pending"
        REDACTED = "REDACTED", "Redacted"

    class CaptureSource(models.TextChoices):
        HUMAN = "HUMAN", "Human upload"
        TOOL = "TOOL", "Tool execution"
        AGENT = "AGENT", "Agent run"
        SYSTEM = "SYSTEM", "System"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    engagement = models.ForeignKey(
        "engagements.Engagement",
        on_delete=models.CASCADE,
        related_name="evidence_artifacts",
    )
    artifact_type = models.CharField(
        max_length=20, choices=ArtifactType.choices, default=ArtifactType.OTHER, db_index=True
    )
    media_type = models.CharField(max_length=128)
    storage_ref = models.CharField(max_length=500, unique=True)
    sha256 = models.CharField(max_length=64, db_index=True)
    size_bytes = models.BigIntegerField()

    classification = models.CharField(
        max_length=20,
        choices=Classification.choices,
        default=Classification.INTERNAL,
        db_index=True,
    )
    redaction_status = models.CharField(
        max_length=20,
        choices=RedactionStatus.choices,
        default=RedactionStatus.ORIGINAL,
        db_index=True,
    )
    provenance = models.JSONField(default=dict, blank=True)

    captured_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="captured_evidence",
    )
    capture_source = models.CharField(
        max_length=10, choices=CaptureSource.choices, default=CaptureSource.HUMAN
    )
    tool_invocation = models.ForeignKey(
        "executions.ToolInvocation",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="evidence_artifacts",
    )
    tool_id = models.CharField(max_length=64, blank=True)
    tool_version = models.CharField(max_length=32, blank=True)
    agent_run_id = models.UUIDField(null=True, blank=True, db_index=True)

    # Stable references to related records in future apps (AGENTS.md §7.3).
    task_id = models.UUIDField(null=True, blank=True, db_index=True)
    finding_id = models.UUIDField(null=True, blank=True, db_index=True)
    endpoint_id = models.UUIDField(null=True, blank=True, db_index=True)
    target_id = models.UUIDField(null=True, blank=True, db_index=True)

    # Derived artifacts (e.g. redactions) reference the untouched original.
    derived_from = models.ForeignKey(
        "self",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="derived_artifacts",
    )
    derivation_reason = models.TextField(blank=True)

    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    last_verified_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["-created_at"]
        indexes = [
            models.Index(
                fields=["engagement", "created_at"],
                name="evidence_eng_created_idx",
            ),
            models.Index(
                fields=["engagement", "artifact_type"],
                name="evidence_eng_type_idx",
            ),
        ]

    def __str__(self) -> str:
        return f"{self.artifact_type} {self.id} ({self.engagement.slug})"
