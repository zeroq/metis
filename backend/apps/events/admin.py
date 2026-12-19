from django.contrib import admin

from .models import Event


@admin.register(Event)
class EventAdmin(admin.ModelAdmin):
    list_display = (
        "event_type",
        "engagement",
        "actor",
        "schema_version",
        "created_at",
        "dispatched_at",
        "dispatch_attempts",
    )
    list_filter = ("event_type", "schema_version")
    search_fields = ("id", "engagement__slug", "event_type", "correlation_id")
    readonly_fields = [field.name for field in Event._meta.fields]

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False
