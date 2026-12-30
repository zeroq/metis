"""Recording HTTP traffic metadata and finding evidence bindings (#70).

Raw request/response bodies live in the evidence store as immutable
``EvidenceArtifact`` rows so redaction, retention, legal hold, and safe export
rules apply consistently. This app stores bounded, sanitized exchange metadata
for search, review, replay planning, and finding provenance.
"""

import uuid

from django.conf import settings
from django.db import models


class TrafficExchange(models.Model):
    """One captured HTTP exchange (request + response) for an engagement."""

    class Source(models.TextChoices):
        PROXY = "PROXY", "Recording proxy"
        TOOL = "TOOL", "Controlled tool"
        REPLAY = "REPLAY", "Replay"
        IMPORT = "IMPORT", "Import"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    engagement = models.ForeignKey(
        "engagements.Engagement",
        on_delete=models.CASCADE,
        related_name="traffic_exchanges",
    )
    source = models.CharField(
        max_length=16, choices=Source.choices, default=Source.TOOL, db_index=True
    )

    method = models.CharField(max_length=16, db_index=True)
    url = models.TextField()
    scheme = models.CharField(max_length=16)
    host = models.CharField(max_length=255, db_index=True)
    port = models.IntegerField(null=True, blank=True)
    path = models.TextField()
    query = models.TextField(blank=True, default="")
    status_code = models.IntegerField(null=True, blank=True, db_index=True)
    reason_phrase = models.CharField(max_length=255, blank=True, default="")

    # Header values are sanitized before persistence; sensitive headers are
    # redacted and never stored verbatim.
    request_headers = models.JSONField(default=dict, blank=True)
    response_headers = models.JSONField(default=dict, blank=True)
    request_media_type = models.CharField(max_length=128, blank=True, default="")
    response_media_type = models.CharField(max_length=128, blank=True, default="")
    request_size = models.BigIntegerField(default=0)
    response_size = models.BigIntegerField(default=0)
    duration_ms = models.IntegerField(null=True, blank=True)

    request_evidence = models.ForeignKey(
        "evidence.EvidenceArtifact",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="+",
    )
    response_evidence = models.ForeignKey(
        "evidence.EvidenceArtifact",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="+",
    )

    tool_invocation = models.ForeignKey(
        "executions.ToolInvocation",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="traffic_exchanges",
    )
    tool_id = models.CharField(max_length=64, blank=True, default="")
    tool_version = models.CharField(max_length=32, blank=True, default="")
    agent_run_id = models.UUIDField(null=True, blank=True, db_index=True)
    task_id = models.UUIDField(null=True, blank=True, db_index=True)
    target = models.ForeignKey(
        "targets.Target",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="traffic_exchanges",
    )
    endpoint = models.ForeignKey(
        "targets.Endpoint",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="traffic_exchanges",
    )
    correlation_id = models.UUIDField(default=uuid.uuid4, editable=False, db_index=True)
    metadata = models.JSONField(default=dict, blank=True)
    capture_error = models.TextField(blank=True, default="")

    captured_at = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        ordering = ["-captured_at", "-id"]
        indexes = [
            models.Index(
                fields=["engagement", "captured_at"],
                name="traffic_eng_captured_idx",
            ),
            models.Index(
                fields=["engagement", "host"],
                name="traffic_eng_host_idx",
            ),
            models.Index(
                fields=["engagement", "status_code"],
                name="traffic_eng_status_idx",
            ),
            models.Index(
                fields=["engagement", "method"],
                name="traffic_eng_method_idx",
            ),
            models.Index(
                fields=["engagement", "task_id"],
                name="traffic_eng_task_idx",
            ),
        ]

    def __str__(self) -> str:
        return f"{self.method} {self.host}{self.path} ({self.status_code})"


class TrafficFindingBinding(models.Model):
    """Links a captured exchange to a finding as supporting/validation proof."""

    class Role(models.TextChoices):
        PRIMARY = "PRIMARY", "Primary proof"
        SUPPORTING = "SUPPORTING", "Supporting evidence"
        VALIDATION = "VALIDATION", "Validation reproduction"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    engagement = models.ForeignKey(
        "engagements.Engagement",
        on_delete=models.CASCADE,
        related_name="traffic_bindings",
    )
    exchange = models.ForeignKey(
        TrafficExchange,
        on_delete=models.CASCADE,
        related_name="bindings",
    )
    finding = models.ForeignKey(
        "findings.Finding",
        on_delete=models.CASCADE,
        related_name="traffic_bindings",
    )
    role = models.CharField(
        max_length=16, choices=Role.choices, default=Role.SUPPORTING, db_index=True
    )
    note = models.TextField(blank=True, default="")
    bound_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="traffic_bindings",
    )
    bound_by_name = models.CharField(max_length=160, blank=True, default="")
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-created_at", "-id"]
        constraints = [
            models.UniqueConstraint(
                fields=["exchange", "finding"],
                name="traffic_unique_exchange_finding",
            )
        ]

    def __str__(self) -> str:
        return f"{self.role} exchange {self.exchange_id} -> finding {self.finding_id}"
