from django.contrib import admin

from .models import AgentMessage, AgentRun


@admin.register(AgentRun)
class AgentRunAdmin(admin.ModelAdmin):
    list_display = (
        "id",
        "agent_id",
        "engagement",
        "status",
        "attempt_number",
        "provider",
        "model",
        "worker_id",
        "created_at",
    )
    list_filter = ("status", "agent_role", "provider")
    search_fields = ("id", "agent_id", "engagement__slug", "task__title", "worker_id")
    readonly_fields = [field.name for field in AgentRun._meta.fields]

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False


@admin.register(AgentMessage)
class AgentMessageAdmin(admin.ModelAdmin):
    list_display = (
        "message_type",
        "engagement",
        "sender_name",
        "recipient_type",
        "recipient",
        "schema_version",
        "created_at",
    )
    list_filter = ("message_type", "sender_type", "recipient_type", "schema_version")
    search_fields = ("id", "engagement__slug", "sender_name", "recipient", "correlation_id")
    readonly_fields = [field.name for field in AgentMessage._meta.fields]

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False
