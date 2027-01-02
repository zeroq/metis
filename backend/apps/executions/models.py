import uuid

from django.db import models


class ToolInvocation(models.Model):
    """Durable audit record for every controlled tool/MCP invocation attempt.

    Rows are created before policy validation so that blocked attempts are
    attributable, and updated with outcome, timing, and evidence references.
    """

    class Status(models.TextChoices):
        RUNNING = "RUNNING", "Running"
        SUCCEEDED = "SUCCEEDED", "Succeeded"
        FAILED = "FAILED", "Failed"
        BLOCKED = "BLOCKED", "Blocked by policy"
        TIMED_OUT = "TIMED_OUT", "Timed out"

    class Transport(models.TextChoices):
        CLI = "cli", "CLI"
        MCP_STDIO = "mcp_stdio", "MCP stdio"
        MCP_HTTP = "mcp_http", "MCP HTTP"

    class IsolationMode(models.TextChoices):
        LOCAL = "local", "Local sandbox (trusted)"
        DOCKER = "docker", "Docker container"
        LOCAL_TRUSTED_FALLBACK = (
            "local_trusted_fallback",
            "Trusted local fallback (Docker unavailable)",
        )

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    correlation_id = models.UUIDField(default=uuid.uuid4, editable=False, db_index=True)
    engagement = models.ForeignKey(
        "engagements.Engagement",
        on_delete=models.CASCADE,
        related_name="tool_invocations",
    )

    tool_id = models.CharField(max_length=64, db_index=True)
    tool_version = models.CharField(max_length=32, blank=True)
    catalog_commit_hash = models.CharField(max_length=40, blank=True)
    transport = models.CharField(max_length=20, choices=Transport.choices, blank=True)
    mcp_tool_name = models.CharField(max_length=128, blank=True)
    isolation_mode = models.CharField(
        max_length=32, choices=IsolationMode.choices, blank=True, default=""
    )

    targets = models.JSONField(default=list, blank=True)
    arguments = models.JSONField(default=dict, blank=True)
    # Sanitized DNS/scope/redirect/egress decisions for this invocation (#49).
    egress_audit = models.JSONField(default=dict, blank=True)
    approved = models.BooleanField(default=False)
    approval_request = models.ForeignKey(
        "approvals.ApprovalRequest",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="tool_invocations",
    )
    task_id = models.UUIDField(null=True, blank=True, db_index=True)
    finding_id = models.UUIDField(null=True, blank=True, db_index=True)
    endpoint_id = models.UUIDField(null=True, blank=True, db_index=True)
    target_id = models.UUIDField(null=True, blank=True, db_index=True)
    agent_run_id = models.UUIDField(null=True, blank=True, db_index=True)

    status = models.CharField(
        max_length=20,
        choices=Status.choices,
        default=Status.RUNNING,
        db_index=True,
    )
    error_message = models.TextField(blank=True)
    exit_code = models.IntegerField(null=True, blank=True)
    output_truncated = models.BooleanField(default=False)

    # Evidence references for captured stdout/stderr (immutable local store).
    stdout_ref = models.CharField(max_length=500, blank=True)
    stdout_sha256 = models.CharField(max_length=64, blank=True)
    stdout_size = models.BigIntegerField(null=True, blank=True)
    stderr_ref = models.CharField(max_length=500, blank=True)
    stderr_sha256 = models.CharField(max_length=64, blank=True)
    stderr_size = models.BigIntegerField(null=True, blank=True)
    evidence_error = models.TextField(blank=True)

    started_at = models.DateTimeField(auto_now_add=True, db_index=True)
    # Set only after validation and per-target concurrency admission succeed;
    # used as the durable concurrency lease marker (#53).
    admitted_at = models.DateTimeField(null=True, blank=True, db_index=True)
    finished_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["-started_at"]
        indexes = [
            models.Index(
                fields=["engagement", "status"],
                name="toolinv_engagement_status_idx",
            ),
            models.Index(
                fields=["engagement", "started_at"],
                name="toolinv_engagement_started_idx",
            ),
        ]

    def __str__(self) -> str:
        return f"{self.tool_id} ({self.status}) @ {self.engagement.slug}"
