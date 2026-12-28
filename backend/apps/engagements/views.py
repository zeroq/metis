from apps.accounts.permissions import (
    EngagementObjectPermission,
    EngagementScopedPermission,
    accessible_engagements,
    can_manage_scope,
    can_read_audit,
)
from django.shortcuts import get_object_or_404
from rest_framework import viewsets
from rest_framework.exceptions import PermissionDenied
from rest_framework.permissions import SAFE_METHODS, IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

from . import services
from .models import ScopeRule
from .serializers import (
    AuditEventSerializer,
    EngagementSerializer,
    ScopeRuleSerializer,
)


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
        if request.method not in SAFE_METHODS and not can_manage_scope(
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


class ReconExpansionView(EngagementChildMixin, APIView):
    """Read-only operator summary of scope expansion candidates (#56)."""

    permission_classes = [IsAuthenticated]

    def get(self, request, engagement_slug):
        from .recon_scope import expansion_summary

        return Response(expansion_summary(self.engagement))


class ReconCoverageView(EngagementChildMixin, APIView):
    """Read-only operator summary of recon coverage and escalations (#59)."""

    permission_classes = [IsAuthenticated]

    def get(self, request, engagement_slug):
        from apps.agents.recon_coverage import recon_coverage_summary

        return Response(recon_coverage_summary(self.engagement))


class AuditEventViewSet(EngagementChildMixin, viewsets.ReadOnlyModelViewSet):
    serializer_class = AuditEventSerializer
    permission_classes = [IsAuthenticated]

    def initial(self, request, *args, **kwargs):
        super().initial(request, *args, **kwargs)
        if not can_read_audit(request.user, self.engagement):
            raise PermissionDenied("You do not have access to this engagement.")

    def get_queryset(self):
        return self.engagement.audit_events.select_related("actor").order_by(
            "-created_at"
        )
