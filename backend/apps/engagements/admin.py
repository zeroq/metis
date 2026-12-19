from django.contrib import admin

from .models import Engagement, EngagementMembership, ScopeRule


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

