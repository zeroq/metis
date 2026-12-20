from django.contrib import admin

from .models import ApprovalDecision, ApprovalRequest


class ApprovalDecisionInline(admin.StackedInline):
    model = ApprovalDecision
    extra = 0
    readonly_fields = ("id", "decision", "actor", "actor_name", "rationale", "constraints", "created_at")
    can_delete = False


@admin.register(ApprovalRequest)
class ApprovalRequestAdmin(admin.ModelAdmin):
    list_display = ("id", "engagement", "tool_id", "status", "task", "expires_at", "created_at")
    list_filter = ("status", "action_type")
    search_fields = ("id", "tool_id", "engagement__slug", "rationale")
    inlines = [ApprovalDecisionInline]
    readonly_fields = (
        "id",
        "engagement",
        "action",
        "action_fingerprint",
        "created_at",
        "updated_at",
        "decided_at",
    )
