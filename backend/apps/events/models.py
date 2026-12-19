import uuid

from django.conf import settings
from django.db import models


class Event(models.Model):
    """Versioned durable domain event and transactional outbox row.

    Events are persisted in SQLite inside the same transaction as the state
    change that produced them (AGENTS.md §3.3). WebSocket delivery is only a
    notification layer; clients recover from this table through the API.
    """

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    engagement = models.ForeignKey(
        "engagements.Engagement",
        on_delete=models.CASCADE,
        related_name="events",
    )
    event_type = models.CharField(max_length=80, db_index=True)
    schema_version = models.PositiveSmallIntegerField(default=1)
    actor = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        related_name="collaboration_events",
        null=True,
        blank=True,
    )
    payload = models.JSONField(default=dict, blank=True)
    correlation_id = models.CharField(max_length=64, blank=True, default="", db_index=True)
    task_id = models.UUIDField(null=True, blank=True, db_index=True)
    finding_id = models.UUIDField(null=True, blank=True, db_index=True)
    agent_run_id = models.UUIDField(null=True, blank=True, db_index=True)
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    dispatched_at = models.DateTimeField(null=True, blank=True, db_index=True)
    dispatch_attempts = models.PositiveIntegerField(default=0)
    last_dispatch_error = models.TextField(blank=True, default="")

    class Meta:
        ordering = ["-created_at", "-id"]
        indexes = [
            models.Index(
                fields=["engagement", "created_at"],
                name="event_eng_created_idx",
            ),
            models.Index(
                fields=["engagement", "event_type", "created_at"],
                name="event_eng_type_created_idx",
            ),
            models.Index(
                fields=["dispatched_at", "created_at"],
                name="event_dispatch_pending_idx",
            ),
        ]

    def __str__(self) -> str:
        return f"{self.event_type} on {self.engagement_id} ({self.id})"
