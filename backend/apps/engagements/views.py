from apps.accounts.permissions import (
    EngagementObjectPermission,
    EngagementScopedPermission,
    accessible_engagements,
    can_delete_engagement,
    can_manage_engagement,
    can_manage_scope,
    can_manage_tasks,
    can_read_audit,
)
from django.shortcuts import get_object_or_404
from rest_framework import status, viewsets
from rest_framework.decorators import action
from rest_framework.exceptions import PermissionDenied, ValidationError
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

    @action(detail=True, methods=["delete"], url_path="permanent-delete")
    def permanent_delete(self, request, slug=None):
        """Permanently delete an engagement and all related data/artifacts."""
        instance = self.get_object()
        if not can_delete_engagement(request.user, instance):
            raise PermissionDenied(
                "Only engagement leads, creators, or staff may permanently "
                "delete an engagement."
            )
        confirmation = request.data.get("confirmation_slug")
        try:
            services.permanently_delete_engagement(
                engagement=instance,
                actor=request.user,
                confirmation_slug=confirmation,
            )
        except services.EngagementDeletionBlocked as exc:
            return Response(
                {
                    "detail": str(exc),
                    "blocked": True,
                    "blocking": exc.blocking,
                },
                status=status.HTTP_409_CONFLICT,
            )
        return Response(status=status.HTTP_204_NO_CONTENT)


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


class AssessmentCoverageView(EngagementChildMixin, APIView):
    """Read-only assessment coverage and completion explanation (#50)."""

    permission_classes = [IsAuthenticated]

    def get(self, request, engagement_slug):
        from apps.agents.assessment_coverage import assessment_coverage_summary

        return Response(assessment_coverage_summary(self.engagement))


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


class EngagementExecutionView(EngagementChildMixin, APIView):
    """Read-only execution-policy, throttling, stop, and active-work summary (#53)."""

    permission_classes = [IsAuthenticated]

    def get(self, request, engagement_slug):
        from . import execution_control

        return Response(execution_control.execution_status(self.engagement))


class EngagementStopView(EngagementChildMixin, APIView):
    """Operator emergency stop: block claims/tool calls and pause active work (#53)."""

    permission_classes = [IsAuthenticated]

    def post(self, request, engagement_slug):
        from . import execution_control

        if not (
            can_manage_engagement(request.user, self.engagement)
            or can_manage_tasks(request.user, self.engagement)
        ):
            raise PermissionDenied(
                "Only engagement leads and operators may stop execution."
            )
        reason = request.data.get("reason", "")
        if not isinstance(reason, str):
            raise ValidationError({"reason": "Reason must be a string."})
        if len(reason) > 2000:
            raise ValidationError({"reason": "Reason must be at most 2000 characters."})
        engagement = execution_control.stop_engagement_execution(
            engagement=self.engagement, actor=request.user, reason=reason
        )
        return Response(execution_control.execution_status(engagement))


class EngagementResumeView(EngagementChildMixin, APIView):
    """Controlled resume after an emergency stop; does not grant approvals (#53)."""

    permission_classes = [IsAuthenticated]

    def post(self, request, engagement_slug):
        from . import execution_control

        if not (
            can_manage_engagement(request.user, self.engagement)
            or can_manage_tasks(request.user, self.engagement)
        ):
            raise PermissionDenied(
                "Only engagement leads and operators may resume execution."
            )
        rationale = request.data.get("rationale", request.data.get("reason", ""))
        if not isinstance(rationale, str):
            raise ValidationError({"rationale": "Rationale must be a string."})
        if len(rationale) > 2000:
            raise ValidationError(
                {"rationale": "Rationale must be at most 2000 characters."}
            )
        engagement = execution_control.resume_engagement_execution(
            engagement=self.engagement, actor=request.user, rationale=rationale
        )
        return Response(execution_control.execution_status(engagement))
