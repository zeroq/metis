"""Action-bound human approval requests and immutable decisions."""

import uuid

from django.conf import settings
from django.db import models


class ApprovalRequest(models.Model):
    class Status(models.TextChoices):
        PENDING = "PENDING", "Pending"
        APPROVED = "APPROVED", "Approved"
        DENIED = "DENIED", "Denied"
        EXPIRED = "EXPIRED", "Expired"
        CANCELLED = "CANCELLED", "Cancelled"

    class ActionType(models.TextChoices):
        TOOL_EXECUTION = "TOOL_EXECUTION", "Tool execution"
        SCOPE_CHANGE = "SCOPE_CHANGE", "Scope change"
        RECON_EXPANSION = "RECON_EXPANSION", "Recon expansion"
        REPORT_RELEASE = "REPORT_RELEASE", "Report release"
        REPORT_EXPORT_OVERRIDE = "REPORT_EXPORT_OVERRIDE", "Restricted evidence export override"
        EVIDENCE_PURGE = "EVIDENCE_PURGE", "Evidence purge"
        HUMAN_ATTENTION = "HUMAN_ATTENTION", "Human attention"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    engagement = models.ForeignKey(
        "engagements.Engagement",
        on_delete=models.CASCADE,
        related_name="approval_requests",
    )
    status = models.CharField(
        max_length=16, choices=Status.choices, default=Status.PENDING, db_index=True
    )
    action_type = models.CharField(
        max_length=32,
        choices=ActionType.choices,
        default=ActionType.TOOL_EXECUTION,
        db_index=True,
    )
    tool_id = models.CharField(max_length=64, blank=True, default="")
    tool_version = models.CharField(max_length=32, blank=True, default="")
    targets = models.JSONField(default=list, blank=True)
    action = models.JSONField(default=dict, blank=True)
    action_fingerprint = models.CharField(max_length=64, db_index=True)
    rationale = models.TextField()
    expected_impact = models.TextField(blank=True, default="")
    constraints = models.JSONField(default=dict, blank=True)
    task = models.ForeignKey(
        "tasks.Task",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="approval_requests",
    )
    agent_run = models.ForeignKey(
        "agents.AgentRun",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="approval_requests",
    )
    requested_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="requested_approvals",
    )
    requested_by_name = models.CharField(max_length=160, blank=True, default="")
    provenance = models.JSONField(default=dict, blank=True)
    expires_at = models.DateTimeField(db_index=True)
    decided_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-created_at"]
        indexes = [
            models.Index(
                fields=["engagement", "status"], name="approval_eng_status_idx"
            ),
            models.Index(
                fields=["engagement", "created_at"], name="approval_eng_created_idx"
            ),
            models.Index(
                fields=["status", "expires_at"], name="approval_status_expires_idx"
            ),
        ]

    def __str__(self) -> str:
        return f"Approval {self.id} {self.tool_id or self.action_type} ({self.status})"


class ApprovalDecision(models.Model):
    class Decision(models.TextChoices):
        APPROVED = "APPROVED", "Approved"
        DENIED = "DENIED", "Denied"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    approval_request = models.OneToOneField(
        ApprovalRequest,
        on_delete=models.CASCADE,
        related_name="decision",
    )
    decision = models.CharField(max_length=16, choices=Decision.choices)
    actor = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="approval_decisions",
    )
    actor_name = models.CharField(max_length=160, blank=True, default="")
    rationale = models.TextField(blank=True, default="")
    constraints = models.JSONField(default=dict, blank=True)
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)

    def __str__(self) -> str:
        return f"{self.decision} by {self.actor_name or self.actor_id}"
