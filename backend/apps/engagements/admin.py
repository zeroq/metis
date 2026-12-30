from django.contrib import admin

from .models import (
    Engagement,
    EngagementDeletionAudit,
    EngagementMembership,
    ScopeRule,
)


class EngagementMembershipInline(admin.TabularInline):
    model = EngagementMembership
    extra = 1


class ScopeRuleInline(admin.TabularInline):
    model = ScopeRule
    extra = 1


@admin.register(Engagement)
class EngagementAdmin(admin.ModelAdmin):
    list_display = ("slug", "name", "status", "created_by", "created_at")
    list_filter = ("status",)
    search_fields = ("slug", "name")
    prepopulated_fields = {"slug": ("name",)}
    inlines = [EngagementMembershipInline, ScopeRuleInline]


@admin.register(ScopeRule)
class ScopeRuleAdmin(admin.ModelAdmin):
    list_display = ("engagement", "rule_type", "target_kind", "pattern", "created_at")
    list_filter = ("rule_type", "target_kind")



@admin.register(EngagementDeletionAudit)
class EngagementDeletionAuditAdmin(admin.ModelAdmin):
    list_display = ("engagement_slug", "actor_username", "created_at")
    search_fields = ("engagement_slug", "actor_username")
    readonly_fields = (
        "id",
        "engagement_id",
        "engagement_slug",
        "actor",
        "actor_username",
        "deleted_counts",
        "git_commit_hash",
        "correlation_id",
        "created_at",
    )

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False
