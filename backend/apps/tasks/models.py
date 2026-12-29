import uuid

from django.conf import settings
from django.db import models


class Task(models.Model):
    """Persisted unit of engagement work (AGENTS.md §4.4)."""

    class Status(models.TextChoices):
        QUEUED = "QUEUED", "Queued"
        CLAIMED = "CLAIMED", "Claimed"
        RUNNING = "RUNNING", "Running"
        WAITING_FOR_INPUT = "WAITING_FOR_INPUT", "Waiting for input"
        WAITING_FOR_APPROVAL = "WAITING_FOR_APPROVAL", "Waiting for approval"
        PAUSED = "PAUSED", "Paused (execution stopped)"
        COMPLETED = "COMPLETED", "Completed"
        FAILED = "FAILED", "Failed"
        CANCELLED = "CANCELLED", "Cancelled"

    class Priority(models.TextChoices):
        LOW = "LOW", "Low"
        MEDIUM = "MEDIUM", "Medium"
        HIGH = "HIGH", "High"
        CRITICAL = "CRITICAL", "Critical"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    engagement = models.ForeignKey(
        "engagements.Engagement",
        on_delete=models.CASCADE,
        related_name="tasks",
    )
    title = models.CharField(max_length=200)
    description = models.TextField(blank=True, default="")
    status = models.CharField(
        max_length=24,
        choices=Status.choices,
        default=Status.QUEUED,
        db_index=True,
    )
    priority = models.CharField(
        max_length=10,
        choices=Priority.choices,
        default=Priority.MEDIUM,
        db_index=True,
    )
    owner = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        related_name="owned_tasks",
        null=True,
        blank=True,
    )
    assigned_agent = models.CharField(max_length=120, blank=True, default="")
    provider = models.CharField(max_length=80, blank=True, default="")
    model = models.CharField(max_length=160, blank=True, default="")
    scope = models.TextField(blank=True, default="")
    metadata = models.JSONField(default=dict, blank=True)
    idempotency_key = models.CharField(
        max_length=200, null=True, blank=True, unique=True
    )
    timeout_seconds = models.PositiveIntegerField(default=300)
    max_retries = models.PositiveSmallIntegerField(default=2)
    attempt_count = models.PositiveSmallIntegerField(default=0)
    claimed_by = models.CharField(max_length=160, blank=True, default="", db_index=True)
    claimed_at = models.DateTimeField(null=True, blank=True)
    lease_expires_at = models.DateTimeField(null=True, blank=True, db_index=True)
    last_heartbeat_at = models.DateTimeField(null=True, blank=True)
    depends_on = models.ManyToManyField(
        "self",
        symmetrical=False,
        blank=True,
        related_name="dependents",
    )
    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        related_name="created_tasks",
        null=True,
        blank=True,
    )
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    updated_at = models.DateTimeField(auto_now=True, db_index=True)

    class Meta:
        ordering = ["-updated_at", "-created_at"]
        indexes = [
            models.Index(
                fields=["engagement", "status"],
                name="task_eng_status_idx",
            ),
            models.Index(
                fields=["engagement", "updated_at"],
                name="task_eng_updated_idx",
            ),
            models.Index(
                fields=["engagement", "status", "updated_at"],
                name="task_eng_status_updated_idx",
            ),
        ]

    def __str__(self) -> str:
        return f"{self.title} ({self.status})"
