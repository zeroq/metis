"""Report API endpoints."""

from __future__ import annotations

import hashlib
import uuid

from apps.accounts.permissions import (
    accessible_engagements,
    can_contribute_evidence,
    can_generate_reports,
    can_read_evidence,
    can_release_reports,
    can_review_reports,
)
from apps.approvals import services as approval_services
from apps.engagements.audit import record_audit_event
from apps.engagements.autonomy import gate_enabled
from apps.engagements.models import EngagementAuditEvent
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
from .models import Report
from .serializers import (
    ReportCreateInput,
    ReportEvidencePrepareInput,
    ReportListSerializer,
    ReportRationaleInput,
    ReportReviewInput,
    ReportSerializer,
)


class ReportViewSet(viewsets.GenericViewSet):
    """Engagement-scoped report listing, generation, review, release, and export."""

    serializer_class = ReportSerializer
    permission_classes = [IsAuthenticated]
    lookup_field = "pk"

    def get_format_suffix(self, **kwargs):
        # ``format`` is the report export format (markdown/json/html/pdf), not
        # DRF's renderer override query parameter.
        return None

    def perform_content_negotiation(self, request, force=False):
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
        return self.engagement.reports.select_related(
            "generated_by", "reviewed_by", "released_by", "regenerated_from"
        ).order_by("-created_at")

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

    @action(detail=False, methods=["get"], url_path="evidence/readiness")
    def evidence_readiness(self, request, *args, **kwargs):
        return Response(services.report_evidence_readiness(self.engagement))

    @action(detail=False, methods=["post"], url_path="evidence/prepare")
    def prepare_evidence(self, request, *args, **kwargs):
        if not can_generate_reports(request.user, self.engagement):
            raise PermissionDenied(
                "You do not have permission to prepare report evidence for this engagement."
            )
        if not can_contribute_evidence(request.user, self.engagement):
            raise PermissionDenied(
                "Only engagement leads and operators may prepare redacted evidence."
            )
        serializer = ReportEvidencePrepareInput(data=request.data or {})
        serializer.is_valid(raise_exception=True)
        artifact_ids = (
            {str(value) for value in serializer.validated_data["artifact_ids"]}
            if "artifact_ids" in serializer.validated_data
            else None
        )
        result = services.prepare_report_evidence(
            self.engagement, actor=request.user, artifact_ids=artifact_ids
        )
        return Response(result)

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

    @action(detail=True, methods=["post"], url_path="submit-review")
    def submit_review(self, request, *args, **kwargs):
        if not can_generate_reports(request.user, self.engagement):
            raise PermissionDenied(
                "You do not have permission to submit reports for review."
            )
        serializer = ReportRationaleInput(data=request.data)
        serializer.is_valid(raise_exception=True)
        report = services.submit_report_for_review(
            report=self.get_object(),
            actor=request.user,
            rationale=serializer.validated_data.get("rationale", ""),
        )
        return Response(ReportSerializer(report).data)

    @action(detail=True, methods=["post"], url_path="review")
    def review(self, request, *args, **kwargs):
        if not can_review_reports(request.user, self.engagement):
            raise PermissionDenied("You do not have permission to review reports.")
        serializer = ReportReviewInput(data=request.data)
        serializer.is_valid(raise_exception=True)
        report = services.review_report(
            report=self.get_object(),
            actor=request.user,
            decision=serializer.validated_data["decision"],
            rationale=serializer.validated_data.get("rationale", ""),
        )
        return Response(ReportSerializer(report).data)

    @action(detail=True, methods=["post"], url_path="release")
    def release(self, request, *args, **kwargs):
        if not can_release_reports(request.user, self.engagement):
            raise PermissionDenied("You do not have permission to release reports.")
        serializer = ReportRationaleInput(data=request.data)
        serializer.is_valid(raise_exception=True)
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
        report = services.release_report(
            report=report,
            actor=request.user,
            rationale=serializer.validated_data.get("rationale", ""),
        )
        return Response(ReportSerializer(report).data)

    @action(detail=True, methods=["get"], url_path="diff")
    def diff(self, request, *args, **kwargs):
        report = self.get_object()
        return Response(services.report_source_diff(report))

    @action(detail=True, methods=["post"], url_path="regenerate")
    def regenerate(self, request, *args, **kwargs):
        if not can_generate_reports(request.user, self.engagement):
            raise PermissionDenied(
                "You do not have permission to regenerate reports for this engagement."
            )
        report = services.regenerate_report(
            report=self.get_object(), actor=request.user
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
        if report.status != Report.Status.RELEASED:
            return JsonResponse(
                {
                    "detail": "Report must be reviewed and explicitly released before export.",
                    "status": report.status,
                },
                status=status.HTTP_409_CONFLICT,
            )
        safe_export, unsafe_items = services.report_export_safety(report)
        override_approval = None
        if not safe_export:
            override_approval = approval_services.ensure_report_export_override_approval(
                engagement=self.engagement,
                report=report,
                actor=request.user,
                rationale=(
                    "Report export requested for report containing restricted or "
                    "unredacted evidence: "
                    + ", ".join(
                        f"{item.get('id')} ({item.get('reason')})"
                        for item in unsafe_items
                    )
                ),
            )
            from apps.approvals.models import ApprovalRequest

            if override_approval.status != ApprovalRequest.Status.APPROVED:
                return JsonResponse(
                    {
                        "detail": (
                            "Safe-export check blocked report export: restricted or "
                            "unredacted evidence requires explicit human authorization."
                        ),
                        "approval_id": str(override_approval.id),
                        "approval_status": override_approval.status,
                        "action_type": override_approval.action_type,
                        "expires_at": override_approval.expires_at.isoformat(),
                        "unsafe_evidence": unsafe_items,
                    },
                    status=status.HTTP_409_CONFLICT,
                )
        export_format = request.query_params.get("format", "markdown").lower()
        if export_format not in ("markdown", "json", "html", "pdf"):
            return JsonResponse(
                {
                    "detail": "Unsupported format. Use 'markdown', 'json', 'html', or 'pdf'."
                },
                status=status.HTTP_400_BAD_REQUEST,
            )
        git_service = GitStoreService()
        if export_format == "markdown":
            relative_path = report.git_path
            expected_hash = report.sha256
            filename = f"report_{report.id}.md"
            content_type = "text/markdown; charset=utf-8"
        elif export_format == "json":
            relative_path = report.manifest_path
            expected_hash = report.manifest_sha256
            filename = f"manifest_{report.id}.json"
            content_type = "application/json"
        elif export_format == "html":
            relative_path = report.html_path
            expected_hash = report.html_sha256
            filename = f"report_{report.id}.html"
            content_type = "text/html; charset=utf-8"
        else:
            relative_path = report.pdf_path
            expected_hash = report.pdf_sha256
            filename = f"report_{report.id}.pdf"
            content_type = "application/pdf"
        try:
            content = git_service.read_text(relative_path)
        except (GitStoreError, FileNotFoundError, ValueError):
            return JsonResponse(
                {"detail": "Report artifact is unavailable."},
                status=status.HTTP_404_NOT_FOUND,
            )
        content_bytes = content.encode("utf-8")
        actual_hash = hashlib.sha256(content_bytes).hexdigest()
        if actual_hash != expected_hash:
            return JsonResponse(
                {"detail": "Report artifact integrity verification failed."},
                status=status.HTTP_409_CONFLICT,
            )
        response = HttpResponse(content_bytes, content_type=content_type)
        response["Content-Disposition"] = f'attachment; filename="{filename}"'
        response["X-Content-SHA256"] = actual_hash
        correlation_id = str(uuid.uuid4())
        record_audit_event(
            engagement=self.engagement,
            actor=request.user,
            action=EngagementAuditEvent.Action.REPORT_EXPORTED,
            target_type="report",
            target_id=str(report.id),
            summary=f"Report exported as {export_format}: {report.title}",
            details={
                "report_id": str(report.id),
                "format": export_format,
                "sha256": actual_hash,
                "git_commit_hash": report.git_commit_hash,
                "export_override_approval_id": (
                    str(override_approval.id) if override_approval is not None else None
                ),
                "unsafe_evidence_count": len(unsafe_items),
            },
            rationale="Exported a verified released report artifact.",
            correlation_id=correlation_id,
        )
        if override_approval is not None:
            record_audit_event(
                engagement=self.engagement,
                actor=request.user,
                action=EngagementAuditEvent.Action.REPORT_EXPORT_OVERRIDE_USED,
                target_type="report",
                target_id=str(report.id),
                summary=(
                    f"Restricted-evidence export override used for report {report.id}."
                ),
                details={
                    "report_id": str(report.id),
                    "format": export_format,
                    "approval_id": str(override_approval.id),
                    "unsafe_evidence": unsafe_items,
                },
                rationale="Exported report after explicit authorized override approval.",
                correlation_id=correlation_id,
            )
        return response
