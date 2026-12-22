"""Persisted agent runs and structured agent collaboration messages."""

import uuid

from django.conf import settings
from django.db import models


class AgentRun(models.Model):
    """Durable execution record for one attempt to run an agent on a task."""

    class Status(models.TextChoices):
        CLAIMED = "CLAIMED", "Claimed"
        RUNNING = "RUNNING", "Running"
        WAITING_FOR_INPUT = "WAITING_FOR_INPUT", "Waiting for input"
        WAITING_FOR_APPROVAL = "WAITING_FOR_APPROVAL", "Waiting for approval"
        COMPLETED = "COMPLETED", "Completed"
        FAILED = "FAILED", "Failed"
        CANCELLED = "CANCELLED", "Cancelled"
        TIMED_OUT = "TIMED_OUT", "Timed out"
        INTERRUPTED = "INTERRUPTED", "Interrupted"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    engagement = models.ForeignKey(
        "engagements.Engagement",
        on_delete=models.CASCADE,
        related_name="agent_runs",
    )
    task = models.ForeignKey(
        "tasks.Task",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="agent_runs",
    )
    agent_id = models.CharField(max_length=120, blank=True, default="")
    agent_version = models.CharField(max_length=32, blank=True, default="")
    agent_commit_hash = models.CharField(max_length=64, blank=True, default="")
    agent_role = models.CharField(max_length=40, blank=True, default="")
    provider = models.CharField(max_length=80, blank=True, default="")
    model = models.CharField(max_length=160, blank=True, default="")
    status = models.CharField(
        max_length=24,
        choices=Status.choices,
        default=Status.CLAIMED,
        db_index=True,
    )
    attempt_number = models.PositiveIntegerField(default=1)
    worker_id = models.CharField(max_length=160, blank=True, default="", db_index=True)
    correlation_id = models.UUIDField(default=uuid.uuid4, editable=False, db_index=True)
    metadata = models.JSONField(default=dict, blank=True)
    output = models.JSONField(default=dict, blank=True)
    usage = models.JSONField(default=dict, blank=True)
    error_message = models.TextField(blank=True, default="")
    lease_expires_at = models.DateTimeField(null=True, blank=True, db_index=True)
    started_at = models.DateTimeField(null=True, blank=True)
    finished_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-created_at"]
        constraints = [
            models.UniqueConstraint(
                fields=["task", "attempt_number"],
                name="unique_task_attempt_run",
            )
        ]
        indexes = [
            models.Index(
                fields=["engagement", "status"],
                name="agent_run_eng_status_idx",
            ),
            models.Index(
                fields=["worker_id", "status"],
                name="agent_run_worker_status_idx",
            ),
            models.Index(
                fields=["status", "lease_expires_at"],
                name="agent_run_status_lease_idx",
            ),
        ]

    def __str__(self) -> str:
        return f"{self.agent_id or 'agent'} attempt {self.attempt_number} ({self.status})"


class AgentMessage(models.Model):
    """Typed, schema-versioned agent-to-agent/human collaboration message."""

    class MessageType(models.TextChoices):
        OBSERVATION = "OBSERVATION", "Observation"
        QUESTION = "QUESTION", "Question"
        EVIDENCE_REQUEST = "EVIDENCE_REQUEST", "Evidence request"
        TASK_ASSIGNMENT = "TASK_ASSIGNMENT", "Task assignment"
        TASK_STATUS = "TASK_STATUS", "Task status"
        FINDING_CREATED = "FINDING_CREATED", "Finding created"
        FINDING_UPDATED = "FINDING_UPDATED", "Finding updated"
        CHALLENGE = "CHALLENGE", "Challenge"
        VALIDATION_RESULT = "VALIDATION_RESULT", "Validation result"
        DECISION = "DECISION", "Decision"
        APPROVAL_REQUEST = "APPROVAL_REQUEST", "Approval request"
        APPROVAL_RESULT = "APPROVAL_RESULT", "Approval result"

    class SenderType(models.TextChoices):
        AGENT = "AGENT", "Agent"
        HUMAN = "HUMAN", "Human"
        SYSTEM = "SYSTEM", "System"

    class RecipientType(models.TextChoices):
        BROADCAST = "BROADCAST", "Broadcast"
        AGENT = "AGENT", "Agent"
        HUMAN = "HUMAN", "Human"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    engagement = models.ForeignKey(
        "engagements.Engagement",
        on_delete=models.CASCADE,
        related_name="agent_messages",
    )
    task = models.ForeignKey(
        "tasks.Task",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="agent_messages",
    )
    finding_id = models.UUIDField(null=True, blank=True, db_index=True)
    agent_run = models.ForeignKey(
        AgentRun,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="messages",
    )
    sender_type = models.CharField(
        max_length=12, choices=SenderType.choices, default=SenderType.SYSTEM
    )
    sender_actor = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="agent_messages",
    )
    sender_name = models.CharField(max_length=160, blank=True, default="")
    recipient_type = models.CharField(
        max_length=12, choices=RecipientType.choices, default=RecipientType.BROADCAST
    )
    recipient = models.CharField(max_length=160, blank=True, default="")
    message_type = models.CharField(max_length=32, choices=MessageType.choices, db_index=True)
    schema_version = models.PositiveSmallIntegerField(default=1)
    payload = models.JSONField(default=dict, blank=True)
    correlation_id = models.CharField(max_length=64, blank=True, default="", db_index=True)
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        ordering = ["-created_at", "-id"]
        indexes = [
            models.Index(
                fields=["engagement", "created_at"],
                name="agent_msg_eng_created_idx",
            ),
            models.Index(
                fields=["engagement", "message_type", "created_at"],
                name="agent_msg_eng_type_created_idx",
            ),
        ]

    def __str__(self) -> str:
        return f"{self.message_type} from {self.sender_name or self.sender_type}"


class OrchestrationDecision(models.Model):
    """Idempotent record of an autonomous workflow transition and its rationale.

    Orchestration reacts to durable events/messages and records why each
    materialization or enqueue happened (AGENTS.md §4.6). The unique
    idempotency key makes retries, event replay, and approval resumes safe.
    """

    class Action(models.TextChoices):
        OBSERVATION_MATERIALIZED = "OBSERVATION_MATERIALIZED", "Observation materialized"
        OBSERVATION_REJECTED = "OBSERVATION_REJECTED", "Observation rejected"
        FOLLOW_UP_TASK_CREATED = "FOLLOW_UP_TASK_CREATED", "Follow-up task created"
        FOLLOW_UP_TASK_MERGED = "FOLLOW_UP_TASK_MERGED", "Follow-up task merged"
        KICKOFF_ENQUEUED = "KICKOFF_ENQUEUED", "Kickoff task enqueued"
        VALIDATION_ENQUEUED = "VALIDATION_ENQUEUED", "Validation task enqueued"
        REVIEW_ENQUEUED = "REVIEW_ENQUEUED", "Review task enqueued"
        POC_TASK_ENQUEUED = "POC_TASK_ENQUEUED", "Per-vulnerability test enqueued"
        POC_ARTIFACT_RECORDED = "POC_ARTIFACT_RECORDED", "Per-vulnerability test recorded"
        APPROVAL_GATE_ENQUEUED = "APPROVAL_GATE_ENQUEUED", "Approval gate enqueued"
        APPROVAL_GATE_RESOLVED = "APPROVAL_GATE_RESOLVED", "Approval gate resolved"
        SKIPPED = "SKIPPED", "Skipped"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    engagement = models.ForeignKey(
        "engagements.Engagement",
        on_delete=models.CASCADE,
        related_name="orchestration_decisions",
    )
    idempotency_key = models.CharField(max_length=200, unique=True)
    action = models.CharField(max_length=40, choices=Action.choices, db_index=True)
    source_event_id = models.UUIDField(null=True, blank=True, db_index=True)
    task = models.ForeignKey(
        "tasks.Task",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="orchestration_decisions",
    )
    rationale = models.TextField(blank=True, default="")
    details = models.JSONField(default=dict, blank=True)
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        ordering = ["-created_at", "-id"]
        indexes = [
            models.Index(
                fields=["engagement", "action", "created_at"],
                name="orch_decision_eng_action_idx",
            ),
        ]

    def __str__(self) -> str:
        return f"{self.action} ({self.idempotency_key})"
