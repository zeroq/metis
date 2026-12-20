from django.contrib import admin

from .models import Endpoint, Target


@admin.register(Target)
class TargetAdmin(admin.ModelAdmin):
    list_display = ("kind", "identifier", "engagement", "validation_status", "confidence", "last_seen_at")
    list_filter = ("kind", "validation_status", "confidence")
    search_fields = ("identifier", "name", "engagement__slug")
    readonly_fields = ("id", "provenance", "created_at", "updated_at", "first_seen_at", "last_seen_at")


@admin.register(Endpoint)
class EndpointAdmin(admin.ModelAdmin):
    list_display = ("method", "path", "host", "engagement", "validation_status", "last_seen_at")
    list_filter = ("method", "validation_status", "confidence")
    search_fields = ("path", "host", "engagement__slug", "behavior")
    readonly_fields = ("id", "normalized_key", "provenance", "created_at", "updated_at", "first_seen_at", "last_seen_at")
