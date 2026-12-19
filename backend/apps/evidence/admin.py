from django.contrib import admin

from .models import EvidenceArtifact


@admin.register(EvidenceArtifact)
class EvidenceArtifactAdmin(admin.ModelAdmin):
    list_display = (
        "id",
        "engagement",
        "artifact_type",
        "media_type",
        "size_bytes",
        "classification",
        "redaction_status",
        "capture_source",
        "created_at",
    )
    list_filter = (
        "artifact_type",
        "classification",
        "redaction_status",
        "capture_source",
    )
    search_fields = ("id", "engagement__slug", "tool_id", "sha256")
    readonly_fields = [field.name for field in EvidenceArtifact._meta.fields]

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False
