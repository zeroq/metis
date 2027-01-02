from django.contrib import admin

from .models import ToolInvocation


@admin.register(ToolInvocation)
class ToolInvocationAdmin(admin.ModelAdmin):
    list_display = (
        "tool_id",
        "engagement",
        "status",
        "transport",
        "isolation_mode",
        "exit_code",
        "started_at",
        "finished_at",
    )
    list_filter = ("status", "transport", "tool_id")
    search_fields = ("tool_id", "mcp_tool_name", "engagement__slug")
    readonly_fields = (
        "id",
        "correlation_id",
        "engagement",
        "tool_id",
        "tool_version",
        "catalog_commit_hash",
        "transport",
        "mcp_tool_name",
        "isolation_mode",
        "targets",
        "arguments",
        "egress_audit",
        "approved",
        "status",
        "error_message",
        "exit_code",
        "output_truncated",
        "stdout_ref",
        "stdout_sha256",
        "stdout_size",
        "stderr_ref",
        "stderr_sha256",
        "stderr_size",
        "evidence_error",
        "started_at",
        "finished_at",
    )

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False
