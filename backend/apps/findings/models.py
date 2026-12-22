"""Finding lifecycle, validation, challenges, and status transition history."""

import uuid

from django.conf import settings
from django.db import models


class Finding(models.Model):
    class Severity(models.TextChoices):
        INFO = "INFO", "Informational"
        LOW = "LOW", "Low"
        MEDIUM = "MEDIUM", "Medium"
        HIGH = "HIGH", "High"
        CRITICAL = "CRITICAL", "Critical"

    class Confidence(models.TextChoices):
        LOW = "LOW", "Low"
        MEDIUM = "MEDIUM", "Medium"
        HIGH = "HIGH", "High"

    class Status(models.TextChoices):
        NEW = "NEW", "New"
        TRIAGE = "TRIAGE", "Triage"
        NEEDS_EVIDENCE = "NEEDS_EVIDENCE", "Needs evidence"
        VALIDATING = "VALIDATING", "Validating"
        CONFIRMED = "CONFIRMED", "Confirmed"
        FALSE_POSITIVE = "FALSE_POSITIVE", "False positive"
        INCONCLUSIVE = "INCONCLUSIVE", "Inconclusive"
        DUPLICATE = "DUPLICATE", "Duplicate"
        NEEDS_HUMAN_REVIEW = "NEEDS_HUMAN_REVIEW", "Needs human review"
        ACCEPTED_RISK = "ACCEPTED_RISK", "Accepted risk"
        CLOSED = "CLOSED", "Closed"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    engagement = models.ForeignKey(
        "engagements.Engagement",
        on_delete=models.CASCADE,
        related_name="findings",
    )
    title = models.CharField(max_length=200)
    description = models.TextField(blank=True, default="")
    severity = models.CharField(
        max_length=16, choices=Severity.choices, default=Severity.MEDIUM, db_index=True
    )
    confidence = models.CharField(
        max_length=10, choices=Confidence.choices, default=Confidence.MEDIUM, db_index=True
    )
    status = models.CharField(
        max_length=24, choices=Status.choices, default=Status.NEW, db_index=True
    )
    target = models.ForeignKey(
        "targets.Target",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="findings",
    )
    endpoint = models.ForeignKey(
        "targets.Endpoint",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="findings",
    )
    reported_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="reported_findings",
    )
    reported_by_name = models.CharField(max_length=160, blank=True, default="")
    reported_by_agent_run_id = models.UUIDField(null=True, blank=True, db_index=True)
    validation_rationale = models.TextField(blank=True, default="")
    reviewed_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="reviewed_findings",
    )
    reviewed_at = models.DateTimeField(null=True, blank=True)
    duplicate_of = models.ForeignKey(
        "self",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="duplicates",
    )
    tasks = models.ManyToManyField(
        "tasks.Task", related_name="findings", blank=True
    )
    metadata = models.JSONField(default=dict, blank=True)
    idempotency_key = models.CharField(
        max_length=200, null=True, blank=True, unique=True
    )
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    updated_at = models.DateTimeField(auto_now=True, db_index=True)

    class Meta:
        ordering = ["-created_at"]
        indexes = [
            models.Index(
                fields=["engagement", "status"], name="finding_eng_status_idx"
            ),
            models.Index(
                fields=["engagement", "severity"], name="finding_eng_severity_idx"
            ),
            models.Index(
                fields=["engagement", "created_at"], name="finding_eng_created_idx"
            ),
        ]

    def __str__(self) -> str:
        return f"{self.title} ({self.status}, {self.severity}/{self.confidence})"


class FindingTransition(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    finding = models.ForeignKey(
        Finding, on_delete=models.CASCADE, related_name="transitions"
    )
    engagement = models.ForeignKey(
        "engagements.Engagement",
        on_delete=models.CASCADE,
        related_name="finding_transitions",
    )
    from_status = models.CharField(max_length=24, blank=True, default="")
    to_status = models.CharField(max_length=24, db_index=True)
    actor = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="finding_transitions",
    )
    actor_name = models.CharField(max_length=160, blank=True, default="")
    rationale = models.TextField(blank=True, default="")
    metadata = models.JSONField(default=dict, blank=True)
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        ordering = ["-created_at", "-id"]

    def __str__(self) -> str:
        return f"{self.from_status or '(new)'} -> {self.to_status}"


class FindingChallenge(models.Model):
    class Kind(models.TextChoices):
        CHALLENGE = "CHALLENGE", "Challenge"
        EVIDENCE_REQUEST = "EVIDENCE_REQUEST", "Evidence request"

    class Status(models.TextChoices):
        OPEN = "OPEN", "Open"
        RESOLVED = "RESOLVED", "Resolved"
        REJECTED = "REJECTED", "Rejected"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    finding = models.ForeignKey(
        Finding, on_delete=models.CASCADE, related_name="challenges"
    )
    engagement = models.ForeignKey(
        "engagements.Engagement",
        on_delete=models.CASCADE,
        related_name="finding_challenges",
    )
    kind = models.CharField(
        max_length=20, choices=Kind.choices, default=Kind.CHALLENGE
    )
    message = models.TextField()
    status = models.CharField(
        max_length=16, choices=Status.choices, default=Status.OPEN, db_index=True
    )
    raised_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="raised_finding_challenges",
    )
    raised_by_name = models.CharField(max_length=160, blank=True, default="")
    raised_by_agent_run_id = models.UUIDField(null=True, blank=True, db_index=True)
    resolution = models.TextField(blank=True, default="")
    resolved_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="resolved_finding_challenges",
    )
    resolved_by_name = models.CharField(max_length=160, blank=True, default="")
    resolved_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        ordering = ["-created_at", "-id"]

    def __str__(self) -> str:
        return f"{self.kind} on {self.finding_id} ({self.status})"
