from django.contrib import admin

from .models import TrafficExchange, TrafficFindingBinding


@admin.register(TrafficExchange)
class TrafficExchangeAdmin(admin.ModelAdmin):
    list_display = (
        "id",
        "engagement",
        "method",
        "host",
        "path",
        "status_code",
        "source",
        "captured_at",
    )
    list_filter = ("source", "method", "status_code")
    search_fields = ("id", "engagement__slug", "host", "path", "tool_id")
    readonly_fields = [field.name for field in TrafficExchange._meta.fields]

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False


@admin.register(TrafficFindingBinding)
class TrafficFindingBindingAdmin(admin.ModelAdmin):
    list_display = (
        "id",
        "engagement",
        "exchange",
        "finding",
        "role",
        "bound_by_name",
        "created_at",
    )
    list_filter = ("role",)
    search_fields = ("id", "engagement__slug", "exchange__id", "finding__title")
    readonly_fields = [field.name for field in TrafficFindingBinding._meta.fields]

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False
