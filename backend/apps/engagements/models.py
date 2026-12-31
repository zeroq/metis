import uuid

from django.conf import settings
from django.db import models
from django.utils import timezone


def default_execution_policy() -> dict:
    """Safe defaults for engagement-level tool execution (AGENTS.md §8.3)."""
    from .execution_policy import default_execution_policy as _defaults

    return _defaults()


def default_autonomy_policy() -> dict:
    """Human-decision gates for an otherwise autonomous engagement (#46).

    Activation/initial scope is the human kickoff boundary. After that the
    workflow advances autonomously unless a configured gate applies. Gates
    are action-bound and pause only the affected branch (AGENTS.md §1.5/§8.2).
    """
    return {
        "mode": "AUTONOMOUS",
        # Satisfied by the explicit authorized activation transition itself.
        "require_activation_approval": True,
        "require_scope_expansion_approval": True,
        "require_intrusive_action_approval": True,
        "approval_required_tools": [],
        "require_report_release_approval": False,
        "attention_required_for_questions": True,
        "approval_ttl_seconds": 86400,
        "attention_ttl_seconds": 3600,
    }


def default_model_policy() -> dict:
    """Explicit per-engagement provider/model routing policy (#28)."""
    return {}


def default_completion_policy() -> dict:
    """Deterministic assessment completion criteria and stall bounds (#50)."""
    return {
        "required_categories": ["recon", "web", "api", "validation", "poc"],
        "require_all_scope_units": True,
        "require_all_targets_processed": True,
        "require_endpoint_tests": True,
        "require_candidate_findings_resolved": True,
        "require_pocs_settled": True,
        "require_evidence_review_resolved": True,
        "require_no_blocking_attention": True,
        "auto_complete": True,
        "stall_no_progress_seconds": 1800,
        "max_failed_attempts": 3,
    }


def default_evidence_policy() -> dict:
    """Policy-driven evidence scanning, redaction, retention, and purge (#55)."""
    return {
        "scan_on_capture": True,
        "require_redaction_by_default": True,
        "purge_requires_approval": True,
        "retention_days_by_classification": {
            "PUBLIC": 365,
            "INTERNAL": 365,
            "SENSITIVE": 180,
            "RESTRICTED": 90,
        },
        "pii_patterns": ["EMAIL", "SSN", "CREDIT_CARD", "PHONE"],
        "custom_patterns": [],
    }


class Engagement(models.Model):
    class Status(models.TextChoices):
        DRAFT = "DRAFT", "Draft"
        ACTIVE = "ACTIVE", "Active"
        PAUSED = "PAUSED", "Paused"
        COMPLETED = "COMPLETED", "Completed"
        ARCHIVED = "ARCHIVED", "Archived"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    slug = models.SlugField(max_length=80, unique=True)
    name = models.CharField(max_length=200)
    description = models.TextField(blank=True)
    status = models.CharField(
        max_length=20,
        choices=Status.choices,
        default=Status.DRAFT,
        db_index=True,
    )
    # Engagement-level allowlist for tools/MCP servers (Section 8.3)
    allowed_tools = models.JSONField(default=list, blank=True)
    # Engagement-level execution limits and isolation requirements (Section 8.3)
    execution_policy = models.JSONField(default=default_execution_policy, blank=True)
    # Explicit operator emergency stop state; distinct from scope/policy (#53).
    execution_stopped_at = models.DateTimeField(null=True, blank=True, db_index=True)
    execution_stop_reason = models.TextField(blank=True, default="")
    execution_stopped_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="stopped_engagements",
    )
    # Policy-defined human-decision gates; autonomy is the default (#46).
    autonomy_policy = models.JSONField(default=default_autonomy_policy, blank=True)
    # Explicit per-engagement provider/model routing and model policy (#28).
    model_policy = models.JSONField(default=default_model_policy, blank=True)
    # Evidence scanning, redaction, retention, legal hold, and purge policy (#55).
    evidence_policy = models.JSONField(default=default_evidence_policy, blank=True)
    # Deterministic assessment coverage/completion and stall criteria (#50).
    completion_policy = models.JSONField(
        default=default_completion_policy, blank=True
    )
    git_commit_hash = models.CharField(max_length=40, blank=True)

    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.PROTECT,
        related_name="created_engagements",
    )
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self) -> str:
        return f"{self.slug} ({self.status})"


class EngagementMembership(models.Model):
    class Role(models.TextChoices):
        LEAD = "LEAD", "Engagement Lead"
        OPERATOR = "OPERATOR", "Operator"
        REVIEWER = "REVIEWER", "Reviewer"
        OBSERVER = "OBSERVER", "Observer"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    engagement = models.ForeignKey(
        Engagement,
        on_delete=models.CASCADE,
        related_name="memberships",
    )
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="engagement_memberships",
    )
    role = models.CharField(max_length=20, choices=Role.choices, default=Role.OPERATOR)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["engagement", "user"],
                name="unique_engagement_user_membership",
            )
        ]

    def __str__(self) -> str:
        return f"{self.user} -> {self.engagement.slug} ({self.role})"


class ScopeRule(models.Model):
    class RuleType(models.TextChoices):
        ALLOW = "ALLOW", "Allow"
        EXCLUDE = "EXCLUDE", "Exclude"

    class TargetKind(models.TextChoices):
        DOMAIN = "DOMAIN", "Domain / Hostname"
        CIDR = "CIDR", "IP Address or CIDR"
        URL_PREFIX = "URL_PREFIX", "URL Prefix"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    engagement = models.ForeignKey(
        Engagement,
        on_delete=models.CASCADE,
        related_name="scope_rules",
    )
    rule_type = models.CharField(
        max_length=10,
        choices=RuleType.choices,
        default=RuleType.ALLOW,
        db_index=True,
    )
    target_kind = models.CharField(
        max_length=20,
        choices=TargetKind.choices,
        db_index=True,
    )
    pattern = models.CharField(max_length=500)
    notes = models.TextField(blank=True)

    added_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.PROTECT,
        related_name="added_scope_rules",
    )
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["rule_type", "created_at"]
        constraints = [
            models.UniqueConstraint(
                fields=["engagement", "rule_type", "target_kind", "pattern"],
                name="unique_scope_rule_per_engagement",
            )
        ]

    def __str__(self) -> str:
        return f"[{self.rule_type}] {self.target_kind}: {self.pattern}"


class ReconCandidate(models.Model):
    """Deterministic, deduplicated recon target candidate from approved scope (#56).

    Large CIDR/wildcard expansions are represented by a marker candidate in
    ``PENDING_APPROVAL`` until an action-bound human gate is approved.
    """

    class Kind(models.TextChoices):
        DOMAIN = "DOMAIN", "Domain / Hostname"
        IP = "IP", "IP address"
        URL_PREFIX = "URL_PREFIX", "URL prefix"
        CIDR = "CIDR", "CIDR expansion marker"
        WILDCARD = "WILDCARD", "Wildcard expansion marker"

    class State(models.TextChoices):
        READY = "READY", "Ready for recon"
        PENDING_APPROVAL = "PENDING_APPROVAL", "Pending approval"
        EXPANDED = "EXPANDED", "Expansion approved and applied"
        REJECTED = "REJECTED", "Rejected / skipped"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    engagement = models.ForeignKey(
        Engagement,
        on_delete=models.CASCADE,
        related_name="recon_candidates",
    )
    key = models.CharField(max_length=200)
    kind = models.CharField(max_length=20, choices=Kind.choices)
    value = models.CharField(max_length=500)
    state = models.CharField(
        max_length=20, choices=State.choices, default=State.READY, db_index=True
    )
    reason = models.TextField(blank=True, default="")
    resolved_addresses = models.JSONField(default=list, blank=True)
    sources = models.JSONField(default=list, blank=True)
    approval = models.ForeignKey(
        "approvals.ApprovalRequest",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="recon_candidates",
    )
    metadata = models.JSONField(default=dict, blank=True)
    first_seen_at = models.DateTimeField(auto_now_add=True, db_index=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["first_seen_at", "id"]
        constraints = [
            models.UniqueConstraint(
                fields=["engagement", "key"],
                name="unique_recon_candidate_per_engagement",
            )
        ]
        indexes = [
            models.Index(
                fields=["engagement", "state"], name="recon_cand_eng_state_idx"
            ),
        ]

    def __str__(self):
        return f"{self.kind}:{self.value} ({self.state})"


class ReconCoverage(models.Model):
    """Durable recon coverage unit for an approved candidate or discovered target.

    Scope-candidate rows track whether the kickoff recon work was processed or
    blocked/skipped and why. Follow-up rows track one normalized
    target/role/scheme/auth branch, the endpoints/ports already delivered to a
    specialist task, and whether the branch is active, covered, partial, or
    escalated. Repeated sweeps update the same row instead of fanning out
    duplicate tasks (#59).
    """

    class Stage(models.TextChoices):
        SCOPE = "SCOPE", "Scope candidate recon"
        FOLLOW_UP = "FOLLOW_UP", "Discovered target follow-up"

    class Status(models.TextChoices):
        PENDING = "PENDING", "Pending"
        IN_PROGRESS = "IN_PROGRESS", "In progress"
        RETRYING = "RETRYING", "Retrying"
        COVERED = "COVERED", "Covered"
        PARTIAL = "PARTIAL", "Partial results"
        BLOCKED = "BLOCKED", "Blocked"
        SKIPPED = "SKIPPED", "Skipped"
        FAILED = "FAILED", "Failed"
        ABANDONED = "ABANDONED", "Abandoned"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    engagement = models.ForeignKey(
        Engagement,
        on_delete=models.CASCADE,
        related_name="recon_coverage",
    )
    stage = models.CharField(max_length=16, choices=Stage.choices, db_index=True)
    branch_key = models.CharField(max_length=200)
    candidate = models.ForeignKey(
        ReconCandidate,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="coverage_records",
    )
    target = models.ForeignKey(
        "targets.Target",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="recon_coverage",
    )
    task = models.ForeignKey(
        "tasks.Task",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="recon_coverage",
    )
    attention_request = models.ForeignKey(
        "approvals.ApprovalRequest",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="recon_coverage",
    )
    agent_role = models.CharField(max_length=40, blank=True, default="")
    variant_scheme = models.CharField(max_length=16, blank=True, default="")
    variant_auth = models.CharField(max_length=120, blank=True, default="")
    status = models.CharField(
        max_length=16, choices=Status.choices, default=Status.PENDING, db_index=True
    )
    reason = models.TextField(blank=True, default="")
    observed_hosts = models.JSONField(default=list, blank=True)
    observed_urls = models.JSONField(default=list, blank=True)
    observed_endpoint_ids = models.JSONField(default=list, blank=True)
    observed_ports = models.JSONField(default=list, blank=True)
    delivered_endpoint_ids = models.JSONField(default=list, blank=True)
    delivered_ports = models.JSONField(default=list, blank=True)
    skipped = models.JSONField(default=list, blank=True)
    retry_count = models.PositiveSmallIntegerField(default=0)
    provenance = models.JSONField(default=dict, blank=True)
    metadata = models.JSONField(default=dict, blank=True)
    last_transition_at = models.DateTimeField(default=timezone.now, db_index=True)
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["created_at", "id"]
        constraints = [
            models.UniqueConstraint(
                fields=["engagement", "branch_key"],
                name="unique_recon_coverage_branch",
            )
        ]
        indexes = [
            models.Index(
                fields=["engagement", "stage", "status"],
                name="recon_cov_eng_stage_status_idx",
            ),
            models.Index(
                fields=["engagement", "target", "agent_role"],
                name="recon_cov_eng_target_role_idx",
            ),
        ]

    def __str__(self):
        return f"{self.stage}:{self.branch_key} ({self.status})"


class EngagementDeletionAudit(models.Model):
    """Sanitized platform audit record retained after permanent deletion.

    Engagement-scoped rows cascade away with the engagement, so this record
    intentionally stores only identifying metadata and aggregate deleted counts.
    """

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    engagement_id = models.UUIDField(db_index=True)
    engagement_slug = models.SlugField(max_length=80, db_index=True)
    actor = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        related_name="engagement_deletion_audits",
        null=True,
        blank=True,
    )
    actor_username = models.CharField(max_length=160, blank=True, default="")
    deleted_counts = models.JSONField(default=dict, blank=True)
    git_commit_hash = models.CharField(max_length=40, blank=True, default="")
    correlation_id = models.CharField(
        max_length=64, blank=True, default="", db_index=True
    )
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self) -> str:
        return f"Deleted engagement {self.engagement_slug} at {self.created_at}"


class EngagementAuditEvent(models.Model):
    """Persisted audit trail for engagement and scope mutations (AGENTS.md §9)."""

    class Action(models.TextChoices):
        ENGAGEMENT_CREATED = "ENGAGEMENT_CREATED", "Engagement created"
        ENGAGEMENT_UPDATED = "ENGAGEMENT_UPDATED", "Engagement updated"
        ENGAGEMENT_STATUS_CHANGED = "ENGAGEMENT_STATUS_CHANGED", "Engagement status changed"
        ENGAGEMENT_ARCHIVED = "ENGAGEMENT_ARCHIVED", "Engagement archived"
        ENGAGEMENT_EXECUTION_STOPPED = "ENGAGEMENT_EXECUTION_STOPPED", "Engagement execution stopped"
        ENGAGEMENT_EXECUTION_RESUMED = "ENGAGEMENT_EXECUTION_RESUMED", "Engagement execution resumed"
        AGENT_RUN_INTERRUPTED = "AGENT_RUN_INTERRUPTED", "Agent run interrupted"
        SCOPE_RULE_ADDED = "SCOPE_RULE_ADDED", "Scope rule added"
        SCOPE_RULE_UPDATED = "SCOPE_RULE_UPDATED", "Scope rule updated"
        SCOPE_RULE_DELETED = "SCOPE_RULE_DELETED", "Scope rule deleted"
        TASK_CREATED = "TASK_CREATED", "Task created"
        TASK_UPDATED = "TASK_UPDATED", "Task updated"
        TASK_STATUS_CHANGED = "TASK_STATUS_CHANGED", "Task status changed"
        TASK_CLAIMED = "TASK_CLAIMED", "Task claimed"
        TASK_RETRY_SCHEDULED = "TASK_RETRY_SCHEDULED", "Task retry scheduled"
        TASK_INTERRUPTED = "TASK_INTERRUPTED", "Task interrupted"
        EVIDENCE_CAPTURED = "EVIDENCE_CAPTURED", "Evidence captured"
        EVIDENCE_DERIVED = "EVIDENCE_DERIVED", "Evidence derived"
        EVIDENCE_REDACTED = "EVIDENCE_REDACTED", "Evidence redacted"
        EVIDENCE_REVIEWED = "EVIDENCE_REVIEWED", "Evidence sensitivity reviewed"
        EVIDENCE_ORIGINAL_ACCESSED = "EVIDENCE_ORIGINAL_ACCESSED", "Original evidence accessed"
        EVIDENCE_LEGAL_HOLD_PLACED = "EVIDENCE_LEGAL_HOLD_PLACED", "Evidence legal hold placed"
        EVIDENCE_LEGAL_HOLD_RELEASED = "EVIDENCE_LEGAL_HOLD_RELEASED", "Evidence legal hold released"
        EVIDENCE_PURGE_REQUESTED = "EVIDENCE_PURGE_REQUESTED", "Evidence purge requested"
        EVIDENCE_PURGED = "EVIDENCE_PURGED", "Evidence purged"
        EVIDENCE_PURGE_FAILED = "EVIDENCE_PURGE_FAILED", "Evidence purge failed closed"
        EVIDENCE_PURGE_CANCELLED = "EVIDENCE_PURGE_CANCELLED", "Evidence purge cancelled"
        REPORT_EXPORT_OVERRIDE_USED = "REPORT_EXPORT_OVERRIDE_USED", "Restricted report export override used"
        TARGET_DISCOVERED = "TARGET_DISCOVERED", "Target discovered"
        TARGET_UPDATED = "TARGET_UPDATED", "Target updated"
        ENDPOINT_DISCOVERED = "ENDPOINT_DISCOVERED", "Endpoint discovered"
        ENDPOINT_UPDATED = "ENDPOINT_UPDATED", "Endpoint updated"
        FINDING_CREATED = "FINDING_CREATED", "Finding created"
        FINDING_UPDATED = "FINDING_UPDATED", "Finding updated"
        FINDING_TRANSITIONED = "FINDING_TRANSITIONED", "Finding transitioned"
        FINDING_CHALLENGED = "FINDING_CHALLENGED", "Finding challenged"
        FINDING_CHALLENGE_RESOLVED = "FINDING_CHALLENGE_RESOLVED", "Finding challenge resolved"
        FINDING_POC_RECORDED = "FINDING_POC_RECORDED", "Finding PoC test recorded"
        APPROVAL_REQUESTED = "APPROVAL_REQUESTED", "Approval requested"
        APPROVAL_DECIDED = "APPROVAL_DECIDED", "Approval decided"
        APPROVAL_EXPIRED = "APPROVAL_EXPIRED", "Approval expired"
        REPORT_GENERATED = "REPORT_GENERATED", "Report generated"
        REPORT_SUBMITTED = "REPORT_SUBMITTED", "Report submitted for review"
        REPORT_REVIEWED = "REPORT_REVIEWED", "Report reviewed"
        REPORT_RELEASED = "REPORT_RELEASED", "Report released"
        REPORT_REGENERATED = "REPORT_REGENERATED", "Report regenerated"
        REPORT_EXPORTED = "REPORT_EXPORTED", "Report exported"
        KNOWLEDGE_SUPERSEDED = "KNOWLEDGE_SUPERSEDED", "Knowledge entry superseded"
        KNOWLEDGE_RETIRED = "KNOWLEDGE_RETIRED", "Knowledge entry retired"
        KNOWLEDGE_REVALIDATED = "KNOWLEDGE_REVALIDATED", "Knowledge entry revalidated"
        KNOWLEDGE_REVALIDATION_DUE = "KNOWLEDGE_REVALIDATION_DUE", "Knowledge entry revalidation due"
        KNOWLEDGE_REVIEWER_ASSIGNED = "KNOWLEDGE_REVIEWER_ASSIGNED", "Knowledge reviewer assigned"
        KNOWLEDGE_SUBMITTED = "KNOWLEDGE_SUBMITTED", "Knowledge proposal submitted"
        KNOWLEDGE_REVIEWED = "KNOWLEDGE_REVIEWED", "Knowledge proposal reviewed"
        KNOWLEDGE_PUBLISHED = "KNOWLEDGE_PUBLISHED", "Knowledge entry published"
        AGENT_RUN_CANCELLED = "AGENT_RUN_CANCELLED", "Agent run cancelled"
        AGENT_RUN_REQUEUED = "AGENT_RUN_REQUEUED", "Agent run requeued"
        BUDGET_UPDATED = "BUDGET_UPDATED", "Agent budget updated"
        BUDGET_ALERT = "BUDGET_ALERT", "Agent budget alert"
        PLAN_CREATED = "PLAN_CREATED", "Engagement plan created"
        CONFLICT_DETECTED = "CONFLICT_DETECTED", "Conflict detected"
        CONFLICT_RESOLVED = "CONFLICT_RESOLVED", "Conflict resolved"
        MODEL_POLICY_UPDATED = "MODEL_POLICY_UPDATED", "Model and routing policy updated"
        RECON_EXPANSION_EVALUATED = "RECON_EXPANSION_EVALUATED", "Recon scope expansion evaluated"
        RECON_CANDIDATE_GATED = "RECON_CANDIDATE_GATED", "Recon expansion gated for approval"
        RECON_CANDIDATE_REJECTED = "RECON_CANDIDATE_REJECTED", "Recon candidate rejected"
        RECON_EXPANSION_APPROVED = "RECON_EXPANSION_APPROVED", "Recon expansion approved"
        RECON_COVERAGE_UPDATED = "RECON_COVERAGE_UPDATED", "Recon coverage updated"
        RECON_RETRY_SCHEDULED = "RECON_RETRY_SCHEDULED", "Recon retry scheduled"
        RECON_ESCALATED = "RECON_ESCALATED", "Recon branch escalated"
        ASSESSMENT_COVERAGE_UPDATED = "ASSESSMENT_COVERAGE_UPDATED", "Assessment coverage updated"
        ASSESSMENT_COMPLETED = "ASSESSMENT_COMPLETED", "Assessment completion reached"
        STALL_ESCALATED = "STALL_ESCALATED", "Stalled or dead-end work escalated"
        SECRET_CREDENTIAL_REGISTERED = "SECRET_CREDENTIAL_REGISTERED", "Secret credential registered"
        SECRET_CREDENTIAL_UPDATED = "SECRET_CREDENTIAL_UPDATED", "Secret credential updated"
        SECRET_CREDENTIAL_VALIDATED = "SECRET_CREDENTIAL_VALIDATED", "Secret credential validated"
        SECRET_CREDENTIAL_ROTATED = "SECRET_CREDENTIAL_ROTATED", "Secret credential rotated"
        SECRET_CREDENTIAL_REVOKED = "SECRET_CREDENTIAL_REVOKED", "Secret credential revoked"
        SECRET_ACCESSED = "SECRET_ACCESSED", "Secret accessed"
        TRAFFIC_CAPTURED = "TRAFFIC_CAPTURED", "Traffic exchange captured"
        TRAFFIC_REPLAYED = "TRAFFIC_REPLAYED", "Traffic exchange replayed"
        TRAFFIC_REPLAY_BLOCKED = "TRAFFIC_REPLAY_BLOCKED", "Traffic replay blocked by policy"
        TRAFFIC_BOUND = "TRAFFIC_BOUND", "Traffic evidence bound"
        TRAFFIC_UNBOUND = "TRAFFIC_UNBOUND", "Traffic evidence unbound"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    engagement = models.ForeignKey(
        Engagement,
        on_delete=models.CASCADE,
        related_name="audit_events",
    )
    actor = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.PROTECT,
        related_name="engagement_audit_events",
        null=True,
        blank=True,
    )
    action = models.CharField(max_length=40, choices=Action.choices, db_index=True)
    target_type = models.CharField(max_length=40)
    target_id = models.CharField(max_length=64)
    summary = models.CharField(max_length=500)
    details = models.JSONField(default=dict, blank=True)
    rationale = models.TextField(blank=True, default="")
    correlation_id = models.CharField(
        max_length=64, null=True, blank=True, db_index=True
    )
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        ordering = ["-created_at"]
        indexes = [
            models.Index(
                fields=["engagement", "created_at"],
                name="enga_audit_eng_created_idx",
            ),
        ]

    def __str__(self) -> str:
        return f"{self.action} by {self.actor_id} on {self.engagement.slug}"

