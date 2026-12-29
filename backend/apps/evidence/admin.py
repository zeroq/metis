from django.contrib import admin

from .models import (
    EvidenceArtifact,
    EvidenceLegalHold,
    EvidencePurgeJob,
    EvidencePurgeRequest,
    EvidenceScanFinding,
)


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


@admin.register(EvidenceScanFinding)
class EvidenceScanFindingAdmin(admin.ModelAdmin):
    list_display = ("id", "engagement", "artifact", "category", "rule_name", "severity", "status", "created_at")
    list_filter = ("category", "severity", "status")
    search_fields = ("id", "rule_name", "artifact__id", "engagement__slug")
    readonly_fields = [field.name for field in EvidenceScanFinding._meta.fields]

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False


@admin.register(EvidenceLegalHold)
class EvidenceLegalHoldAdmin(admin.ModelAdmin):
    list_display = ("id", "engagement", "artifact", "active", "placed_by_name", "placed_at", "released_at")
    list_filter = ("active",)
    search_fields = ("id", "artifact__id", "engagement__slug", "reference")
    readonly_fields = [field.name for field in EvidenceLegalHold._meta.fields]

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False


@admin.register(EvidencePurgeRequest)
class EvidencePurgeRequestAdmin(admin.ModelAdmin):
    list_display = ("id", "engagement", "artifact", "status", "requested_by_name", "created_at", "completed_at")
    list_filter = ("status",)
    search_fields = ("id", "artifact__id", "engagement__slug")
    readonly_fields = [field.name for field in EvidencePurgeRequest._meta.fields]

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False


@admin.register(EvidencePurgeJob)
class EvidencePurgeJobAdmin(admin.ModelAdmin):
    list_display = ("id", "engagement", "artifact", "status", "verified_integrity", "storage_deleted", "started_at")
    list_filter = ("status",)
    search_fields = ("id", "artifact__id", "engagement__slug")
    readonly_fields = [field.name for field in EvidencePurgeJob._meta.fields]

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False
