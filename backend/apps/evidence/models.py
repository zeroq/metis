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
        HTTP_REQUEST = "HTTP_REQUEST", "HTTP request"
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

    class ScanStatus(models.TextChoices):
        NOT_SCANNED = "NOT_SCANNED", "Not scanned"
        CLEAN = "CLEAN", "Clean"
        FLAGGED = "FLAGGED", "Sensitive data flagged"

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
    scan_status = models.CharField(
        max_length=20,
        choices=ScanStatus.choices,
        default=ScanStatus.NOT_SCANNED,
        db_index=True,
    )
    requires_review = models.BooleanField(default=False, db_index=True)
    # Controlled purge: original bytes are removed from storage but a metadata
    # tombstone remains for audit and integrity history.
    purged_at = models.DateTimeField(null=True, blank=True, db_index=True)
    purged_by_name = models.CharField(max_length=160, blank=True, default="")
    purge_reason = models.TextField(blank=True, default="")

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


class EvidenceScanFinding(models.Model):
    """Reviewable sensitive-data finding produced by policy scanning (#55)."""

    class Category(models.TextChoices):
        SECRET = "SECRET", "Secret / credential"
        PII = "PII", "Personal data"
        CUSTOM = "CUSTOM", "Custom policy pattern"

    class Severity(models.TextChoices):
        LOW = "LOW", "Low"
        MEDIUM = "MEDIUM", "Medium"
        HIGH = "HIGH", "High"
        CRITICAL = "CRITICAL", "Critical"

    class Status(models.TextChoices):
        OPEN = "OPEN", "Open (needs review)"
        ACKNOWLEDGED = "ACKNOWLEDGED", "Acknowledged"
        REDACTED = "REDACTED", "Redacted in derivative"
        FALSE_POSITIVE = "FALSE_POSITIVE", "False positive"
        ACCEPTED = "ACCEPTED", "Accepted risk"
        RESOLVED = "RESOLVED", "Resolved"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    engagement = models.ForeignKey(
        "engagements.Engagement",
        on_delete=models.CASCADE,
        related_name="evidence_scan_findings",
    )
    artifact = models.ForeignKey(
        EvidenceArtifact,
        on_delete=models.CASCADE,
        related_name="scan_findings",
    )
    category = models.CharField(max_length=16, choices=Category.choices, db_index=True)
    rule_name = models.CharField(max_length=128, db_index=True)
    severity = models.CharField(
        max_length=16, choices=Severity.choices, default=Severity.HIGH
    )
    status = models.CharField(
        max_length=20, choices=Status.choices, default=Status.OPEN, db_index=True
    )
    # Never store the raw matched value here; only masked provenance.
    preview = models.CharField(max_length=160, blank=True, default="")
    match_sha256 = models.CharField(max_length=64, blank=True, default="")
    suggested_replacement = models.CharField(max_length=160, blank=True, default="")
    line_number = models.IntegerField(null=True, blank=True)
    review_note = models.TextField(blank=True, default="")
    reviewed_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="reviewed_evidence_findings",
    )
    reviewed_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["created_at", "id"]
        indexes = [
            models.Index(
                fields=["engagement", "status"], name="evfinding_eng_status_idx"
            ),
            models.Index(
                fields=["artifact", "status"], name="evfinding_art_status_idx"
            ),
        ]

    def __str__(self) -> str:
        return f"{self.rule_name} on {self.artifact_id} ({self.status})"


class EvidenceLegalHold(models.Model):
    """Legal hold preventing purge of an artifact or a whole engagement (#55)."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    engagement = models.ForeignKey(
        "engagements.Engagement",
        on_delete=models.CASCADE,
        related_name="evidence_legal_holds",
    )
    artifact = models.ForeignKey(
        EvidenceArtifact,
        on_delete=models.CASCADE,
        null=True,
        blank=True,
        related_name="legal_holds",
    )
    reason = models.TextField()
    reference = models.CharField(max_length=200, blank=True, default="")
    active = models.BooleanField(default=True, db_index=True)
    placed_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="placed_evidence_holds",
    )
    placed_by_name = models.CharField(max_length=160, blank=True, default="")
    placed_at = models.DateTimeField(auto_now_add=True, db_index=True)
    released_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="released_evidence_holds",
    )
    released_by_name = models.CharField(max_length=160, blank=True, default="")
    released_at = models.DateTimeField(null=True, blank=True)
    release_reason = models.TextField(blank=True, default="")

    class Meta:
        ordering = ["-placed_at"]
        indexes = [
            models.Index(
                fields=["engagement", "active"], name="evhold_eng_active_idx"
            ),
            models.Index(
                fields=["artifact", "active"], name="evhold_art_active_idx"
            ),
        ]

    def __str__(self) -> str:
        target = self.artifact_id or self.engagement_id
        return f"Legal hold {self.id} on {target} ({'active' if self.active else 'released'})"


class EvidencePurgeRequest(models.Model):
    class Status(models.TextChoices):
        PENDING_APPROVAL = "PENDING_APPROVAL", "Pending approval"
        APPROVED = "APPROVED", "Approved"
        DENIED = "DENIED", "Denied"
        RUNNING = "RUNNING", "Running"
        COMPLETED = "COMPLETED", "Completed"
        FAILED = "FAILED", "Failed"
        CANCELLED = "CANCELLED", "Cancelled"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    engagement = models.ForeignKey(
        "engagements.Engagement",
        on_delete=models.CASCADE,
        related_name="evidence_purge_requests",
    )
    artifact = models.ForeignKey(
        EvidenceArtifact,
        on_delete=models.CASCADE,
        related_name="purge_requests",
    )
    status = models.CharField(
        max_length=20, choices=Status.choices, default=Status.PENDING_APPROVAL, db_index=True
    )
    reason = models.TextField(blank=True, default="")
    requested_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="requested_evidence_purges",
    )
    requested_by_name = models.CharField(max_length=160, blank=True, default="")
    approval = models.ForeignKey(
        "approvals.ApprovalRequest",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="evidence_purge_requests",
    )
    artifact_sha256 = models.CharField(max_length=64, blank=True, default="")
    failure_reason = models.TextField(blank=True, default="")
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    updated_at = models.DateTimeField(auto_now=True)
    completed_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["-created_at"]
        indexes = [
            models.Index(
                fields=["engagement", "status"], name="evpurge_eng_status_idx"
            ),
            models.Index(
                fields=["artifact", "status"], name="evpurge_art_status_idx"
            ),
        ]

    def __str__(self) -> str:
        return f"Purge {self.id} of {self.artifact_id} ({self.status})"


class EvidencePurgeJob(models.Model):
    class Status(models.TextChoices):
        RUNNING = "RUNNING", "Running"
        COMPLETED = "COMPLETED", "Completed"
        FAILED = "FAILED", "Failed closed"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    request = models.ForeignKey(
        EvidencePurgeRequest,
        on_delete=models.CASCADE,
        related_name="jobs",
    )
    engagement = models.ForeignKey(
        "engagements.Engagement",
        on_delete=models.CASCADE,
        related_name="evidence_purge_jobs",
    )
    artifact = models.ForeignKey(
        EvidenceArtifact,
        on_delete=models.CASCADE,
        related_name="purge_jobs",
    )
    status = models.CharField(
        max_length=16, choices=Status.choices, default=Status.RUNNING, db_index=True
    )
    verified_integrity = models.BooleanField(default=False)
    storage_deleted = models.BooleanField(default=False)
    error = models.TextField(blank=True, default="")
    details = models.JSONField(default=dict, blank=True)
    started_at = models.DateTimeField(auto_now_add=True, db_index=True)
    finished_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["-started_at"]

    def __str__(self) -> str:
        return f"Purge job {self.id} ({self.status})"
