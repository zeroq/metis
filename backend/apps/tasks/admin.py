from django.contrib import admin

from .models import Task


@admin.register(Task)
class TaskAdmin(admin.ModelAdmin):
    list_display = (
        "title",
        "engagement",
        "status",
        "priority",
        "owner",
        "assigned_agent",
        "attempt_count",
        "claimed_by",
        "lease_expires_at",
        "updated_at",
    )
    list_filter = ("status", "priority")
    search_fields = ("title", "engagement__slug", "assigned_agent", "owner__username")
    filter_horizontal = ("depends_on",)
