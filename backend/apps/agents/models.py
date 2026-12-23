"""Persisted agent runs and structured agent collaboration messages."""

import uuid
from decimal import Decimal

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
    prompt_tokens = models.PositiveIntegerField(default=0)
    completion_tokens = models.PositiveIntegerField(default=0)
    total_tokens = models.PositiveIntegerField(default=0)
    estimated_cost_usd = models.DecimalField(
        max_digits=14, decimal_places=6, default=Decimal("0")
    )
    latency_ms = models.PositiveBigIntegerField(null=True, blank=True)
    metrics = models.JSONField(default=dict, blank=True)
    stream_text = models.TextField(blank=True, default="")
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
        ROLE = "ROLE", "Role"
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
    recipient_role = models.CharField(
        max_length=40, blank=True, default="", db_index=True
    )
    thread_id = models.CharField(max_length=64, blank=True, default="", db_index=True)
    mentions = models.JSONField(default=list, blank=True)
    parent_message = models.ForeignKey(
        "self",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="replies",
    )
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
        PLAN_CREATED = "PLAN_CREATED", "Plan created"
        PLAN_STEP_ENQUEUED = "PLAN_STEP_ENQUEUED", "Plan step enqueued"
        MESSAGE_ROUTED = "MESSAGE_ROUTED", "Message routed"
        CONFLICT_DETECTED = "CONFLICT_DETECTED", "Conflict detected"
        CONFLICT_ESCALATED = "CONFLICT_ESCALATED", "Conflict escalated"
        CONFLICT_RESOLVED = "CONFLICT_RESOLVED", "Conflict resolved"
        RUN_CANCELLED = "RUN_CANCELLED", "Agent run cancelled"
        RUN_REQUEUED = "RUN_REQUEUED", "Agent run requeued"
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


class MessageRoute(models.Model):
    """Durable routing decision for one structured collaboration message."""

    class RecipientKind(models.TextChoices):
        ROLE = "ROLE", "Recipient role"
        AGENT = "AGENT", "Agent"
        HUMAN = "HUMAN", "Human"
        BROADCAST = "BROADCAST", "Broadcast"
        THREAD = "THREAD", "Thread"

    class Status(models.TextChoices):
        PENDING = "PENDING", "Pending"
        DISPATCHED = "DISPATCHED", "Dispatched"
        IGNORED = "IGNORED", "Ignored"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    engagement = models.ForeignKey(
        "engagements.Engagement",
        on_delete=models.CASCADE,
        related_name="message_routes",
    )
    message = models.ForeignKey(
        AgentMessage,
        on_delete=models.CASCADE,
        related_name="routes",
    )
    recipient_type = models.CharField(max_length=16, choices=RecipientKind.choices)
    recipient = models.CharField(max_length=160)
    status = models.CharField(
        max_length=16, choices=Status.choices, default=Status.DISPATCHED, db_index=True
    )
    reason = models.CharField(max_length=200, blank=True, default="")
    task = models.ForeignKey(
        "tasks.Task",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="message_routes",
    )
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    dispatched_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["created_at", "id"]
        constraints = [
            models.UniqueConstraint(
                fields=["message", "recipient_type", "recipient"],
                name="unique_message_route_recipient",
            )
        ]
        indexes = [
            models.Index(
                fields=["engagement", "recipient_type", "recipient"],
                name="msg_route_eng_recipient_idx",
            ),
            models.Index(
                fields=["engagement", "status", "created_at"],
                name="msg_route_eng_status_idx",
            ),
        ]

    def __str__(self) -> str:
        return f"{self.recipient_type}:{self.recipient} ({self.status})"


class EngagementPlan(models.Model):
    """Dependency-aware engagement objective plan materialized as tasks (#30)."""

    class Status(models.TextChoices):
        ACTIVE = "ACTIVE", "Active"
        COMPLETED = "COMPLETED", "Completed"
        CANCELLED = "CANCELLED", "Cancelled"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    engagement = models.ForeignKey(
        "engagements.Engagement",
        on_delete=models.CASCADE,
        related_name="agent_plans",
    )
    objective = models.TextField()
    status = models.CharField(
        max_length=16, choices=Status.choices, default=Status.ACTIVE, db_index=True
    )
    idempotency_key = models.CharField(
        max_length=200, null=True, blank=True, unique=True
    )
    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="created_agent_plans",
    )
    metadata = models.JSONField(default=dict, blank=True)
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-created_at", "-id"]

    def __str__(self) -> str:
        return f"Plan {self.id} ({self.status})"


class PlanStep(models.Model):
    class Status(models.TextChoices):
        PENDING = "PENDING", "Pending"
        WAITING_FOR_APPROVAL = "WAITING_FOR_APPROVAL", "Waiting for approval"
        QUEUED = "QUEUED", "Queued"
        COMPLETED = "COMPLETED", "Completed"
        FAILED = "FAILED", "Failed"
        CANCELLED = "CANCELLED", "Cancelled"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    plan = models.ForeignKey(
        EngagementPlan, on_delete=models.CASCADE, related_name="steps"
    )
    key = models.CharField(max_length=80)
    title = models.CharField(max_length=200)
    description = models.TextField(blank=True, default="")
    assigned_agent = models.CharField(max_length=120)
    depends_on_keys = models.JSONField(default=list, blank=True)
    requires_approval = models.BooleanField(default=False)
    approval_reason = models.TextField(blank=True, default="")
    task = models.ForeignKey(
        "tasks.Task",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="plan_steps",
    )
    status = models.CharField(
        max_length=24, choices=Status.choices, default=Status.QUEUED, db_index=True
    )
    metadata = models.JSONField(default=dict, blank=True)
    position = models.PositiveIntegerField(default=0)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["position", "created_at", "id"]
        constraints = [
            models.UniqueConstraint(
                fields=["plan", "key"], name="unique_plan_step_key"
            )
        ]

    def __str__(self) -> str:
        return f"{self.key} ({self.assigned_agent}, {self.status})"


class Conflict(models.Model):
    """Detected conflicting observations/challenges escalated for resolution."""

    class Kind(models.TextChoices):
        OBSERVATION_CONFLICT = "OBSERVATION_CONFLICT", "Observation conflict"
        CHALLENGE_CONFLICT = "CHALLENGE_CONFLICT", "Challenge conflict"
        VALIDATION_CONFLICT = "VALIDATION_CONFLICT", "Validation conflict"

    class Status(models.TextChoices):
        OPEN = "OPEN", "Open"
        ACKNOWLEDGED = "ACKNOWLEDGED", "Acknowledged"
        RESOLVED = "RESOLVED", "Resolved"
        DISMISSED = "DISMISSED", "Dismissed"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    engagement = models.ForeignKey(
        "engagements.Engagement",
        on_delete=models.CASCADE,
        related_name="conflicts",
    )
    kind = models.CharField(max_length=32, choices=Kind.choices, db_index=True)
    status = models.CharField(
        max_length=16, choices=Status.choices, default=Status.OPEN, db_index=True
    )
    dedupe_key = models.CharField(max_length=200, unique=True)
    summary = models.CharField(max_length=500)
    details = models.JSONField(default=dict, blank=True)
    finding = models.ForeignKey(
        "findings.Finding",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="conflicts",
    )
    source_message = models.ForeignKey(
        AgentMessage,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="conflicts_raised",
    )
    escalation_approval = models.ForeignKey(
        "approvals.ApprovalRequest",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="conflicts",
    )
    resolution = models.TextField(blank=True, default="")
    resolved_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="resolved_conflicts",
    )
    resolved_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-created_at", "-id"]
        indexes = [
            models.Index(
                fields=["engagement", "status", "created_at"],
                name="conflict_eng_status_idx",
            ),
            models.Index(
                fields=["engagement", "kind"], name="conflict_eng_kind_idx"
            ),
        ]

    def __str__(self) -> str:
        return f"{self.kind} ({self.status}): {self.summary[:60]}"


class EngagementBudget(models.Model):
    """Per-engagement token/cost budget and alert configuration (#29)."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    engagement = models.OneToOneField(
        "engagements.Engagement",
        on_delete=models.CASCADE,
        related_name="agent_budget",
    )
    token_budget = models.PositiveBigIntegerField(null=True, blank=True)
    cost_budget_usd = models.DecimalField(
        max_digits=14, decimal_places=6, null=True, blank=True
    )
    alert_threshold_percent = models.PositiveSmallIntegerField(default=80)
    hard_stop = models.BooleanField(default=True)
    updated_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="updated_agent_budgets",
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    def __str__(self) -> str:
        return f"Budget for {self.engagement_id}"


class BudgetAlert(models.Model):
    class Kind(models.TextChoices):
        THRESHOLD = "THRESHOLD", "Threshold reached"
        EXCEEDED = "EXCEEDED", "Budget exceeded"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    engagement = models.ForeignKey(
        "engagements.Engagement",
        on_delete=models.CASCADE,
        related_name="budget_alerts",
    )
    budget = models.ForeignKey(
        EngagementBudget, on_delete=models.CASCADE, related_name="alerts"
    )
    kind = models.CharField(max_length=16, choices=Kind.choices, db_index=True)
    dedupe_key = models.CharField(max_length=200, unique=True)
    message = models.CharField(max_length=500)
    token_usage = models.PositiveBigIntegerField(default=0)
    cost_usage_usd = models.DecimalField(
        max_digits=14, decimal_places=6, default=Decimal("0")
    )
    token_budget = models.PositiveBigIntegerField(null=True, blank=True)
    cost_budget_usd = models.DecimalField(
        max_digits=14, decimal_places=6, null=True, blank=True
    )
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        ordering = ["-created_at", "-id"]
        indexes = [
            models.Index(
                fields=["engagement", "created_at"],
                name="budget_alert_eng_created_idx",
            )
        ]

    def __str__(self) -> str:
        return f"{self.kind} alert ({self.engagement_id})"
