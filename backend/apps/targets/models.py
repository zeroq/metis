"""Targets and discovered endpoints with stable IDs and deduplication keys."""

import uuid

from django.conf import settings
from django.db import models


class Target(models.Model):
    class Kind(models.TextChoices):
        DOMAIN = "DOMAIN", "Domain / Hostname"
        IP = "IP", "IP address"
        CIDR = "CIDR", "IP network / CIDR"
        URL = "URL", "URL"

    class Confidence(models.TextChoices):
        LOW = "LOW", "Low"
        MEDIUM = "MEDIUM", "Medium"
        HIGH = "HIGH", "High"

    class ValidationStatus(models.TextChoices):
        UNVALIDATED = "UNVALIDATED", "Unvalidated"
        CANDIDATE = "CANDIDATE", "Candidate"
        VALIDATED = "VALIDATED", "Validated"
        REJECTED = "REJECTED", "Rejected"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    engagement = models.ForeignKey(
        "engagements.Engagement",
        on_delete=models.CASCADE,
        related_name="targets",
    )
    kind = models.CharField(max_length=20, choices=Kind.choices, db_index=True)
    identifier = models.CharField(max_length=500)
    name = models.CharField(max_length=200, blank=True, default="")
    description = models.TextField(blank=True, default="")
    metadata = models.JSONField(default=dict, blank=True)
    discovery_source = models.CharField(max_length=80, blank=True, default="")
    discovered_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="discovered_targets",
    )
    confidence = models.CharField(
        max_length=10, choices=Confidence.choices, default=Confidence.MEDIUM
    )
    validation_status = models.CharField(
        max_length=20,
        choices=ValidationStatus.choices,
        default=ValidationStatus.UNVALIDATED,
        db_index=True,
    )
    provenance = models.JSONField(default=list, blank=True)
    source_task_id = models.UUIDField(null=True, blank=True, db_index=True)
    source_agent_run_id = models.UUIDField(null=True, blank=True, db_index=True)
    tasks = models.ManyToManyField(
        "tasks.Task", related_name="targets", blank=True
    )
    first_seen_at = models.DateTimeField(auto_now_add=True, db_index=True)
    last_seen_at = models.DateTimeField(auto_now_add=True, db_index=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-last_seen_at", "-created_at"]
        constraints = [
            models.UniqueConstraint(
                fields=["engagement", "kind", "identifier"],
                name="unique_target_per_engagement_kind",
            )
        ]
        indexes = [
            models.Index(
                fields=["engagement", "kind"], name="target_eng_kind_idx"
            ),
            models.Index(
                fields=["engagement", "validation_status"],
                name="target_eng_validation_idx",
            ),
        ]

    def __str__(self) -> str:
        return f"{self.kind}:{self.identifier} ({self.engagement.slug})"


class Endpoint(models.Model):
    """Normalized endpoint identity preserving security-relevant variants."""

    class Confidence(models.TextChoices):
        LOW = "LOW", "Low"
        MEDIUM = "MEDIUM", "Medium"
        HIGH = "HIGH", "High"

    class ValidationStatus(models.TextChoices):
        UNVALIDATED = "UNVALIDATED", "Unvalidated"
        CANDIDATE = "CANDIDATE", "Candidate"
        VALIDATED = "VALIDATED", "Validated"
        REJECTED = "REJECTED", "Rejected"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    engagement = models.ForeignKey(
        "engagements.Engagement",
        on_delete=models.CASCADE,
        related_name="endpoints",
    )
    target = models.ForeignKey(
        Target,
        on_delete=models.CASCADE,
        related_name="endpoints",
    )
    method = models.CharField(max_length=16, default="GET")
    scheme = models.CharField(max_length=16, blank=True, default="")
    host = models.CharField(max_length=255, blank=True, default="")
    port = models.PositiveIntegerField(null=True, blank=True)
    path = models.CharField(max_length=2000, default="/")
    auth_context = models.CharField(max_length=200, blank=True, default="")
    parameters = models.JSONField(default=dict, blank=True)
    parameter_shape = models.JSONField(default=list, blank=True)
    behavior = models.CharField(max_length=200, blank=True, default="")
    request_ref = models.CharField(max_length=500, blank=True, default="")
    response_ref = models.CharField(max_length=500, blank=True, default="")
    technology_hints = models.JSONField(default=list, blank=True)
    confidence = models.CharField(
        max_length=10, choices=Confidence.choices, default=Confidence.MEDIUM
    )
    validation_status = models.CharField(
        max_length=20,
        choices=ValidationStatus.choices,
        default=ValidationStatus.UNVALIDATED,
        db_index=True,
    )
    normalized_key = models.CharField(max_length=64, db_index=True)
    discovery_source = models.CharField(max_length=80, blank=True, default="")
    discovered_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="discovered_endpoints",
    )
    provenance = models.JSONField(default=list, blank=True)
    metadata = models.JSONField(default=dict, blank=True)
    source_task_id = models.UUIDField(null=True, blank=True, db_index=True)
    source_agent_run_id = models.UUIDField(null=True, blank=True, db_index=True)
    tasks = models.ManyToManyField(
        "tasks.Task", related_name="endpoints", blank=True
    )
    first_seen_at = models.DateTimeField(auto_now_add=True, db_index=True)
    last_seen_at = models.DateTimeField(auto_now_add=True, db_index=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-last_seen_at", "-created_at"]
        constraints = [
            models.UniqueConstraint(
                fields=["engagement", "target", "normalized_key"],
                name="unique_endpoint_identity_per_engagement",
            )
        ]
        indexes = [
            models.Index(
                fields=["engagement", "method"], name="endpoint_eng_method_idx"
            ),
            models.Index(
                fields=["engagement", "validation_status"],
                name="endpoint_eng_validation_idx",
            ),
        ]

    @property
    def url(self) -> str:
        if not self.scheme or not self.host:
            return self.path
        port = f":{self.port}" if self.port else ""
        return f"{self.scheme}://{self.host}{port}{self.path}"

    def __str__(self) -> str:
        return f"{self.method} {self.url} ({self.engagement.slug})"
