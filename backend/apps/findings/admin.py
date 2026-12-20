from django.contrib import admin

from .models import Finding, FindingChallenge, FindingTransition


class FindingChallengeInline(admin.TabularInline):
    model = FindingChallenge
    extra = 0
    readonly_fields = ("id", "kind", "message", "status", "raised_by_name", "created_at")


class FindingTransitionInline(admin.TabularInline):
    model = FindingTransition
    extra = 0
    readonly_fields = ("id", "from_status", "to_status", "actor_name", "rationale", "created_at")
    can_delete = False


@admin.register(Finding)
class FindingAdmin(admin.ModelAdmin):
    list_display = ("title", "engagement", "severity", "confidence", "status", "duplicate_of", "created_at")
    list_filter = ("status", "severity", "confidence")
    search_fields = ("title", "description", "engagement__slug")
    inlines = [FindingTransitionInline, FindingChallengeInline]
    readonly_fields = ("id", "created_at", "updated_at", "reviewed_at")


@admin.register(FindingChallenge)
class FindingChallengeAdmin(admin.ModelAdmin):
    list_display = ("finding", "kind", "status", "raised_by_name", "created_at")
    list_filter = ("kind", "status")
    search_fields = ("message", "resolution", "finding__title")
