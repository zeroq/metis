"""Report API endpoints."""

from __future__ import annotations

import hashlib

from apps.accounts.permissions import (
    accessible_engagements,
    can_generate_reports,
    can_read_evidence,
)
from apps.approvals import services as approval_services
from apps.engagements.autonomy import gate_enabled
from apps.gitstore.exceptions import GitStoreError
from apps.gitstore.service import GitStoreService
from django.http import HttpResponse, JsonResponse
from django.shortcuts import get_object_or_404
from rest_framework import status, viewsets
from rest_framework.decorators import action
from rest_framework.exceptions import PermissionDenied
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

from . import services
from .serializers import (
    ReportCreateInput,
    ReportListSerializer,
    ReportSerializer,
)


class ReportViewSet(viewsets.GenericViewSet):
    """Engagement-scoped report listing, generation, and verified export.

    Listing/retrieval require engagement view access (including evidence read
    capability so sensitive report content is not exposed accidentally).
    Generation and export require the reports.generate capability.
    """

    serializer_class = ReportSerializer
    permission_classes = [IsAuthenticated]
    lookup_field = "pk"

    def get_format_suffix(self, **kwargs):
        # ``format`` is the report export format (markdown/json), not DRF's
        # renderer override query parameter.
        return None

    def perform_content_negotiation(self, request, force=False):
        # The export action returns a plain Django HttpResponse and treats
        # ``?format=markdown|json`` itself; bypass DRF's URL format override
        # so it does not reject the request before the action runs.
        if getattr(self, "action", None) == "export":
            renderer = self.get_renderers()[0]
            return renderer, renderer.media_type
        return super().perform_content_negotiation(request, force=force)

    def initial(self, request, *args, **kwargs):
        super().initial(request, *args, **kwargs)
        self.engagement = get_object_or_404(
            accessible_engagements(request.user),
            slug=self.kwargs["engagement_slug"],
        )
        if not can_read_evidence(request.user, self.engagement):
            raise PermissionDenied("You do not have access to this engagement.")

    def get_queryset(self):
        return self.engagement.reports.select_related("generated_by").order_by(
            "-created_at"
        )

    def get_serializer_class(self):
        if self.action == "create":
            return ReportCreateInput
        if self.action == "list":
            return ReportListSerializer
        return ReportSerializer

    def list(self, request, *args, **kwargs):
        serializer = ReportListSerializer(self.get_queryset(), many=True)
        return Response(serializer.data)

    def retrieve(self, request, *args, **kwargs):
        report = self.get_object()
        return Response(ReportSerializer(report).data)

    def create(self, request, *args, **kwargs):
        if not can_generate_reports(request.user, self.engagement):
            raise PermissionDenied(
                "You do not have permission to generate reports for this engagement."
            )
        serializer = ReportCreateInput(data=request.data)
        serializer.is_valid(raise_exception=True)
        report = services.generate_report(
            engagement=self.engagement,
            actor=request.user,
            template=serializer.validated_data["template"],
            title=serializer.validated_data.get("title", ""),
        )
        return Response(
            ReportSerializer(report).data, status=status.HTTP_201_CREATED
        )

    @action(detail=True, methods=["get"], url_path="export")
    def export(self, request, *args, **kwargs):
        if not can_generate_reports(request.user, self.engagement):
            raise PermissionDenied(
                "You do not have permission to export reports for this engagement."
            )
        report = self.get_object()
        if gate_enabled(self.engagement, "require_report_release_approval"):
            approval = approval_services.ensure_report_release_approval(
                engagement=self.engagement, report=report, actor=request.user
            )
            from apps.approvals.models import ApprovalRequest

            if approval.status != ApprovalRequest.Status.APPROVED:
                return JsonResponse(
                    {
                        "detail": (
                            "Report release is gated by engagement autonomy "
                            "policy pending human sign-off."
                        ),
                        "approval_id": str(approval.id),
                        "approval_status": approval.status,
                        "action_type": approval.action_type,
                        "expires_at": approval.expires_at.isoformat(),
                    },
                    status=status.HTTP_409_CONFLICT,
                )
        export_format = request.query_params.get("format", "markdown").lower()
        if export_format not in ("markdown", "json"):
            return JsonResponse(
                {"detail": "Unsupported format. Use 'markdown' or 'json'."},
                status=status.HTTP_400_BAD_REQUEST,
            )
        git_service = GitStoreService()
        if export_format == "markdown":
            relative_path = report.git_path
            expected_hash = report.sha256
            filename = f"report_{report.id}.md"
            content_type = "text/markdown; charset=utf-8"
        else:
            relative_path = report.manifest_path
            expected_hash = report.manifest_sha256
            filename = f"manifest_{report.id}.json"
            content_type = "application/json"
        try:
            content = git_service.read_text(relative_path)
        except (GitStoreError, FileNotFoundError, ValueError):
            return JsonResponse(
                {"detail": "Report artifact is unavailable."},
                status=status.HTTP_404_NOT_FOUND,
            )
        actual_hash = hashlib.sha256(content.encode("utf-8")).hexdigest()
        if actual_hash != expected_hash:
            return JsonResponse(
                {"detail": "Report artifact integrity verification failed."},
                status=status.HTTP_409_CONFLICT,
            )
        response = HttpResponse(content.encode("utf-8"), content_type=content_type)
        response["Content-Disposition"] = f'attachment; filename="{filename}"'
        response["X-Content-SHA256"] = actual_hash
        return response
