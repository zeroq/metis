from apps.accounts.permissions import (
    EngagementObjectPermission,
    EngagementScopedPermission,
    can_manage_engagement,
    has_engagement_access,
    is_staff,
)
from django.db.models import Q
from django.shortcuts import get_object_or_404
from rest_framework import viewsets
from rest_framework.exceptions import PermissionDenied
from rest_framework.permissions import SAFE_METHODS, IsAuthenticated

from . import services
from .models import Engagement, ScopeRule
from .serializers import (
    AuditEventSerializer,
    EngagementSerializer,
    ScopeRuleSerializer,
)


def accessible_engagements(user):
    queryset = Engagement.objects.all()
    if is_staff(user):
        return queryset
    return queryset.filter(
        Q(created_by=user) | Q(memberships__user=user)
    ).distinct()


class EngagementViewSet(viewsets.ModelViewSet):
    serializer_class = EngagementSerializer
    lookup_field = "slug"
    permission_classes = [IsAuthenticated, EngagementObjectPermission]

    def get_queryset(self):
        return accessible_engagements(self.request.user).order_by("-created_at")

    def perform_destroy(self, instance):
        services.archive_engagement(engagement=instance, actor=self.request.user)


class EngagementChildMixin:
    """Resolve an accessible engagement from the URL and expose it to serializers."""

    def initial(self, request, *args, **kwargs):
        super().initial(request, *args, **kwargs)
        self.engagement = get_object_or_404(
            accessible_engagements(request.user),
            slug=self.kwargs["engagement_slug"],
        )

    def get_serializer_context(self):
        context = super().get_serializer_context()
        context["engagement"] = getattr(self, "engagement", None)
        return context


class ScopeRuleViewSet(EngagementChildMixin, viewsets.ModelViewSet):
    serializer_class = ScopeRuleSerializer
    permission_classes = [IsAuthenticated, EngagementScopedPermission]

    def initial(self, request, *args, **kwargs):
        super().initial(request, *args, **kwargs)
        if request.method not in SAFE_METHODS and not can_manage_engagement(
            request.user, self.engagement
        ):
            raise PermissionDenied(
                "Only engagement leads may modify scope."
            )

    def get_queryset(self):
        return self.engagement.scope_rules.select_related("added_by").order_by(
            "rule_type", "created_at"
        )

    def perform_destroy(self, instance: ScopeRule):
        services.delete_scope_rule(rule=instance, actor=self.request.user)


class AuditEventViewSet(EngagementChildMixin, viewsets.ReadOnlyModelViewSet):
    serializer_class = AuditEventSerializer
    permission_classes = [IsAuthenticated]

    def initial(self, request, *args, **kwargs):
        super().initial(request, *args, **kwargs)
        if not has_engagement_access(request.user, self.engagement):
            raise PermissionDenied("You do not have access to this engagement.")

    def get_queryset(self):
        return self.engagement.audit_events.select_related("actor").order_by(
            "-created_at"
        )
