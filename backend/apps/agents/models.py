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
        RECON_EXPANSION_EVALUATED = "RECON_EXPANSION_EVALUATED", "Recon expansion evaluated"
        RECON_CANDIDATE_GATED = "RECON_CANDIDATE_GATED", "Recon expansion gated"
        RECON_CANDIDATE_REJECTED = "RECON_CANDIDATE_REJECTED", "Recon candidate rejected"
        RECON_EXPANSION_APPROVED = "RECON_EXPANSION_APPROVED", "Recon expansion approved"
        RECON_COVERAGE_UPDATED = "RECON_COVERAGE_UPDATED", "Recon coverage updated"
        RECON_COVERAGE_REUSED = "RECON_COVERAGE_REUSED", "Recon coverage reused"
        RECON_COVERAGE_SKIPPED = "RECON_COVERAGE_SKIPPED", "Recon coverage skipped"
        RECON_RETRY_SCHEDULED = "RECON_RETRY_SCHEDULED", "Recon retry scheduled"
        RECON_ESCALATED = "RECON_ESCALATED", "Recon branch escalated"
        FOLLOW_UP_TASK_REUSED = "FOLLOW_UP_TASK_REUSED", "Follow-up task reused"
        FOLLOW_UP_TASK_SKIPPED = "FOLLOW_UP_TASK_SKIPPED", "Follow-up task skipped"
        ASSESSMENT_COVERAGE_UPDATED = "ASSESSMENT_COVERAGE_UPDATED", "Assessment coverage updated"
        ASSESSMENT_COMPLETED = "ASSESSMENT_COMPLETED", "Assessment completed"
        STALL_ESCALATED = "STALL_ESCALATED", "Stalled branch escalated"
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


class AssessmentCoverage(models.Model):
    """Durable per-engagement assessment coverage snapshot and completion state (#50)."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    engagement = models.OneToOneField(
        "engagements.Engagement",
        on_delete=models.CASCADE,
        related_name="assessment_coverage",
    )
    snapshot = models.JSONField(default=dict, blank=True)
    is_complete = models.BooleanField(default=False, db_index=True)
    can_complete = models.BooleanField(default=False)
    blocking_reasons = models.JSONField(default=list, blank=True)
    digest = models.CharField(max_length=64, blank=True, default="")
    last_evaluated_at = models.DateTimeField(db_index=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-last_evaluated_at"]

    def __str__(self) -> str:
        return f"AssessmentCoverage({self.engagement_id}, complete={self.is_complete})"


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


class MessageInboxState(models.Model):
    """Per-user read/unread state for structured agent messages (#27)."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    engagement = models.ForeignKey(
        "engagements.Engagement",
        on_delete=models.CASCADE,
        related_name="message_inbox_states",
    )
    message = models.ForeignKey(
        AgentMessage,
        on_delete=models.CASCADE,
        related_name="inbox_states",
    )
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="message_inbox_states",
    )
    read_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["message", "user"],
                name="unique_message_inbox_state_user",
            )
        ]
        indexes = [
            models.Index(
                fields=["engagement", "user", "read_at"],
                name="msg_inbox_user_read_idx",
            )
        ]

    def __str__(self) -> str:
        state = "read" if self.read_at else "unread"
        return f"{self.message_id} for {self.user_id} ({state})"


class ProviderRoute(models.Model):
    """Configurable provider/model route matched by agent role or tier (#28)."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    name = models.CharField(max_length=120, unique=True)
    agent_role = models.CharField(max_length=40, blank=True, default="", db_index=True)
    capability_tier = models.CharField(
        max_length=40, blank=True, default="", db_index=True
    )
    provider = models.CharField(max_length=80, db_index=True)
    model = models.CharField(max_length=160, blank=True, default="")
    priority = models.PositiveIntegerField(default=100, db_index=True)
    enabled = models.BooleanField(default=True, db_index=True)
    required_capabilities = models.JSONField(default=list, blank=True)
    metadata = models.JSONField(default=dict, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["priority", "created_at", "id"]
        indexes = [
            models.Index(
                fields=["enabled", "priority"],
                name="prov_route_enabled_prio_idx",
            )
        ]

    def __str__(self) -> str:
        return f"{self.name}: {self.provider}/{self.model or 'default'}"


class ProviderHealth(models.Model):
    """Observed provider health used for capability/health-aware routing (#28)."""

    class Status(models.TextChoices):
        HEALTHY = "HEALTHY", "Healthy"
        DEGRADED = "DEGRADED", "Degraded"
        UNAVAILABLE = "UNAVAILABLE", "Unavailable"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    provider = models.CharField(max_length=80, db_index=True)
    model = models.CharField(max_length=160, blank=True, default="")
    status = models.CharField(
        max_length=16, choices=Status.choices, default=Status.HEALTHY, db_index=True
    )
    consecutive_failures = models.PositiveIntegerField(default=0)
    failure_count = models.PositiveIntegerField(default=0)
    success_count = models.PositiveIntegerField(default=0)
    last_error_code = models.CharField(max_length=80, blank=True, default="")
    last_error_summary = models.CharField(max_length=300, blank=True, default="")
    last_success_at = models.DateTimeField(null=True, blank=True)
    last_failure_at = models.DateTimeField(null=True, blank=True)
    last_checked_at = models.DateTimeField(null=True, blank=True)
    cooldown_until = models.DateTimeField(null=True, blank=True, db_index=True)
    metadata = models.JSONField(default=dict, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["provider", "model"],
                name="unique_provider_health_model",
            )
        ]
        ordering = ["provider", "model"]

    def __str__(self) -> str:
        return f"{self.provider}/{self.model or 'default'} ({self.status})"


class SecretCredential(models.Model):
    """Non-secret reference to a provider credential in a secret backend (#31).

    Only metadata and a reference (path/ARN/version) are stored here; the
    secret value is resolved at runtime and never persisted or logged.
    """

    class Backend(models.TextChoices):
        ENV = "ENV", "Environment variables"
        VAULT = "VAULT", "HashiCorp Vault"
        AWS_SECRETS_MANAGER = "AWS_SECRETS_MANAGER", "AWS Secrets Manager"
        GCP_SECRET_MANAGER = "GCP_SECRET_MANAGER", "GCP Secret Manager"
        AZURE_KEY_VAULT = "AZURE_KEY_VAULT", "Azure Key Vault"

    class Status(models.TextChoices):
        ACTIVE = "ACTIVE", "Active"
        ROTATING = "ROTATING", "Rotating"
        INVALID = "INVALID", "Invalid"
        REVOKED = "REVOKED", "Revoked"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    engagement = models.ForeignKey(
        "engagements.Engagement",
        on_delete=models.CASCADE,
        null=True,
        blank=True,
        related_name="secret_credentials",
    )
    provider = models.CharField(max_length=80, db_index=True)
    name = models.CharField(max_length=160, db_index=True)
    backend = models.CharField(max_length=32, choices=Backend.choices)
    secret_ref = models.CharField(max_length=500, blank=True, default="")
    options = models.JSONField(default=dict, blank=True)
    status = models.CharField(
        max_length=16, choices=Status.choices, default=Status.ACTIVE, db_index=True
    )
    version = models.PositiveIntegerField(default=1)
    last_validated_at = models.DateTimeField(null=True, blank=True)
    last_rotated_at = models.DateTimeField(null=True, blank=True)
    next_rotation_at = models.DateTimeField(null=True, blank=True, db_index=True)
    rotation_interval_seconds = models.PositiveIntegerField(default=0)
    last_error = models.TextField(blank=True, default="")
    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="created_secret_credentials",
    )
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["provider", "name", "-created_at"]
        constraints = [
            models.UniqueConstraint(
                fields=["engagement", "provider", "name"],
                name="unique_secret_credential_scoped",
            )
        ]
        indexes = [
            models.Index(
                fields=["provider", "name", "status"],
                name="secret_cred_provider_name_idx",
            )
        ]

    def __str__(self) -> str:
        return f"{self.provider}/{self.name} via {self.backend} ({self.status})"


class SecretAccessAudit(models.Model):
    """Audit record for secret access/rotation events without secret values."""

    class Action(models.TextChoices):
        RESOLVE = "RESOLVE", "Resolved for runtime"
        VALIDATE = "VALIDATE", "Validated"
        ROTATE = "ROTATE", "Rotated"
        REGISTER = "REGISTER", "Registered"
        UPDATE = "UPDATE", "Updated"
        REVOKE = "REVOKE", "Revoked"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    engagement = models.ForeignKey(
        "engagements.Engagement",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="secret_access_audits",
    )
    credential = models.ForeignKey(
        SecretCredential,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="access_audits",
    )
    provider = models.CharField(max_length=80, db_index=True)
    secret_name = models.CharField(max_length=160)
    backend = models.CharField(max_length=32)
    action = models.CharField(max_length=16, choices=Action.choices, db_index=True)
    success = models.BooleanField(default=True, db_index=True)
    error_code = models.CharField(max_length=80, blank=True, default="")
    detail = models.TextField(blank=True, default="")
    actor = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="secret_access_audits",
    )
    actor_name = models.CharField(max_length=160, blank=True, default="")
    correlation_id = models.CharField(max_length=64, blank=True, default="", db_index=True)
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        ordering = ["-created_at", "-id"]
        indexes = [
            models.Index(
                fields=["engagement", "created_at"],
                name="secret_audit_eng_created_idx",
            ),
            models.Index(
                fields=["provider", "action", "success"],
                name="secret_audit_prov_action_idx",
            ),
        ]

    def __str__(self) -> str:
        outcome = "ok" if self.success else "failed"
        return f"{self.action} {self.provider}/{self.secret_name} ({outcome})"


class ProviderDefault(models.Model):
    """Global operator-configured default provider/model override (#63).

    A single row (pk=1) stores UI-configured defaults. Blank values mean the
    environment fallback remains effective. Secrets are never stored here.
    """

    SINGLETON_ID = 1

    id = models.PositiveSmallIntegerField(
        primary_key=True, default=SINGLETON_ID, editable=False
    )
    default_provider = models.CharField(max_length=80, blank=True, default="")
    default_model = models.CharField(max_length=160, blank=True, default="")
    updated_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="updated_provider_defaults",
    )
    updated_at = models.DateTimeField(auto_now=True)

    def __str__(self) -> str:
        if not self.default_provider:
            return "Provider defaults: environment fallback"
        return f"Provider defaults: {self.default_provider}/{self.default_model}"


class ProviderDefaultAuditEvent(models.Model):
    """Auditable history of global provider default changes (#63)."""

    class Action(models.TextChoices):
        UPDATED = "UPDATED", "Updated"
        CLEARED = "CLEARED", "Cleared to environment fallback"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    actor = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="provider_default_audit_events",
    )
    actor_name = models.CharField(max_length=160, blank=True, default="")
    action = models.CharField(max_length=16, choices=Action.choices)
    previous_provider = models.CharField(max_length=80, blank=True, default="")
    previous_model = models.CharField(max_length=160, blank=True, default="")
    new_provider = models.CharField(max_length=80, blank=True, default="")
    new_model = models.CharField(max_length=160, blank=True, default="")
    rationale = models.TextField(blank=True, default="")
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        ordering = ["-created_at", "-id"]
        indexes = [
            models.Index(
                fields=["created_at"], name="prov_default_audit_created_idx"
            ),
        ]

    def __str__(self) -> str:
        return (
            f"{self.action}: {self.previous_provider or '-'} -> "
            f"{self.new_provider or '-'} by {self.actor_name or 'system'}"
        )
