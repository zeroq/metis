import base64
import binascii

from apps.accounts.permissions import (
    accessible_engagements,
    can_approve_actions,
    can_contribute_evidence,
    can_read_evidence,
)
from django.http import HttpResponse
from django.shortcuts import get_object_or_404
from django.utils import timezone
from rest_framework import serializers, status
from rest_framework.decorators import action
from rest_framework.exceptions import PermissionDenied, ValidationError
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.viewsets import GenericViewSet, mixins

from . import services
from .models import (
    EvidenceArtifact,
    EvidenceLegalHold,
    EvidencePurgeRequest,
    EvidenceScanFinding,
)
from .storage import EvidenceStorageError


class EvidenceScanFindingSerializer(serializers.ModelSerializer):
    reviewed_by = serializers.SlugRelatedField(slug_field="username", read_only=True)

    class Meta:
        model = EvidenceScanFinding
        fields = [
            "id",
            "artifact",
            "category",
            "rule_name",
            "severity",
            "status",
            "preview",
            "match_sha256",
            "suggested_replacement",
            "line_number",
            "review_note",
            "reviewed_by",
            "reviewed_at",
            "created_at",
            "updated_at",
        ]
        read_only_fields = fields


class EvidenceLegalHoldSerializer(serializers.ModelSerializer):
    placed_by = serializers.SlugRelatedField(
        slug_field="username", read_only=True
    )
    released_by = serializers.SlugRelatedField(
        slug_field="username", read_only=True
    )

    class Meta:
        model = EvidenceLegalHold
        fields = [
            "id",
            "engagement",
            "artifact",
            "reason",
            "reference",
            "active",
            "placed_by",
            "placed_by_name",
            "placed_at",
            "released_by",
            "released_by_name",
            "released_at",
            "release_reason",
        ]
        read_only_fields = fields


class EvidencePurgeRequestSerializer(serializers.ModelSerializer):
    requested_by = serializers.SlugRelatedField(
        slug_field="username", read_only=True
    )
    approval_id = serializers.UUIDField(read_only=True)

    class Meta:
        model = EvidencePurgeRequest
        fields = [
            "id",
            "engagement",
            "artifact",
            "status",
            "reason",
            "requested_by",
            "requested_by_name",
            "approval_id",
            "artifact_sha256",
            "failure_reason",
            "created_at",
            "updated_at",
            "completed_at",
        ]
        read_only_fields = fields


class EvidenceArtifactSerializer(serializers.ModelSerializer):
    captured_by = serializers.SlugRelatedField(slug_field="username", read_only=True)
    tool_invocation = serializers.UUIDField(
        source="tool_invocation_id", read_only=True
    )
    derived_from = serializers.UUIDField(source="derived_from_id", read_only=True)
    scan_findings = EvidenceScanFindingSerializer(many=True, read_only=True)
    open_finding_count = serializers.SerializerMethodField()
    legal_hold = serializers.SerializerMethodField()
    retention_expires_at = serializers.SerializerMethodField()
    export_safe = serializers.SerializerMethodField()

    class Meta:
        model = EvidenceArtifact
        fields = [
            "id",
            "artifact_type",
            "media_type",
            "storage_ref",
            "sha256",
            "size_bytes",
            "classification",
            "redaction_status",
            "provenance",
            "scan_status",
            "requires_review",
            "purged_at",
            "purged_by_name",
            "purge_reason",
            "scan_findings",
            "open_finding_count",
            "legal_hold",
            "retention_expires_at",
            "export_safe",
            "captured_by",
            "capture_source",
            "tool_invocation",
            "tool_id",
            "tool_version",
            "agent_run_id",
            "task_id",
            "finding_id",
            "endpoint_id",
            "target_id",
            "derived_from",
            "derivation_reason",
            "created_at",
            "last_verified_at",
        ]
        read_only_fields = fields

    def get_open_finding_count(self, obj) -> int:
        return sum(
            1
            for finding in obj.scan_findings.all()
            if finding.status == EvidenceScanFinding.Status.OPEN
        )

    def get_legal_hold(self, obj) -> bool:
        return services.active_legal_hold(obj) is not None

    def get_retention_expires_at(self, obj) -> str | None:
        if obj.purged_at is not None:
            return None
        return services.retention_expires_at(obj).isoformat()

    def get_export_safe(self, obj) -> bool:
        safe, _reason = services.artifact_export_safe(obj)
        return safe


class EvidenceCreateSerializer(serializers.Serializer):
    """Explicit input validation for evidence capture and derivation."""

    text = serializers.CharField(
        required=False, allow_blank=True, write_only=True, trim_whitespace=False
    )
    content_base64 = serializers.CharField(
        required=False, write_only=True, trim_whitespace=False
    )
    media_type = serializers.CharField(default="application/octet-stream")
    artifact_type = serializers.ChoiceField(
        choices=EvidenceArtifact.ArtifactType.choices,
        default=EvidenceArtifact.ArtifactType.OTHER,
    )
    classification = serializers.ChoiceField(
        choices=EvidenceArtifact.Classification.choices,
        default=EvidenceArtifact.Classification.INTERNAL,
    )
    redaction_status = serializers.ChoiceField(
        choices=EvidenceArtifact.RedactionStatus.choices, required=False
    )
    provenance = serializers.JSONField(required=False)
    agent_run_id = serializers.UUIDField(required=False, allow_null=True)
    task_id = serializers.UUIDField(required=False, allow_null=True)
    finding_id = serializers.UUIDField(required=False, allow_null=True)
    endpoint_id = serializers.UUIDField(required=False, allow_null=True)
    target_id = serializers.UUIDField(required=False, allow_null=True)
    derived_from = serializers.UUIDField(required=False, allow_null=True)
    derivation_reason = serializers.CharField(
        required=False, allow_blank=True, default=""
    )

    def validate(self, attrs):
        has_text = "text" in attrs
        has_b64 = "content_base64" in attrs
        if has_text == has_b64:
            raise ValidationError(
                "Provide exactly one of 'text' or 'content_base64'."
            )
        if has_b64:
            try:
                attrs["data"] = base64.b64decode(
                    attrs.pop("content_base64"), validate=True
                )
            except (binascii.Error, ValueError) as exc:
                raise ValidationError(
                    {"content_base64": "Must be valid base64."}
                ) from exc
        else:
            attrs["text"] = attrs.get("text", "")
        if "provenance" in attrs and not isinstance(attrs["provenance"], dict):
            raise ValidationError({"provenance": "Must be a JSON object."})
        return attrs


class EvidenceReasonSerializer(serializers.Serializer):
    rationale = serializers.CharField(required=False, allow_blank=True, default="")
    reason = serializers.CharField(required=False, allow_blank=True, default="")
    derivation_reason = serializers.CharField(
        required=False, allow_blank=True, default=""
    )
    reference = serializers.CharField(required=False, allow_blank=True, default="")
    decision = serializers.CharField(required=False, allow_blank=True, default="")
    force = serializers.BooleanField(required=False, default=False)
    dry_run = serializers.BooleanField(required=False, default=False)


class EvidenceViewSet(
    mixins.ListModelMixin,
    mixins.RetrieveModelMixin,
    mixins.CreateModelMixin,
    GenericViewSet,
):
    """Append-only evidence API scoped to an engagement (AGENTS.md §7.3)."""

    serializer_class = EvidenceArtifactSerializer
    permission_classes = [IsAuthenticated]
    lookup_field = "pk"

    def initial(self, request, *args, **kwargs):
        super().initial(request, *args, **kwargs)
        self.engagement = get_object_or_404(
            accessible_engagements(request.user),
            slug=self.kwargs["engagement_slug"],
        )
        if not can_read_evidence(request.user, self.engagement):
            raise PermissionDenied("You do not have access to this engagement.")

    def get_queryset(self):
        queryset = self.engagement.evidence_artifacts.select_related(
            "captured_by", "derived_from", "tool_invocation"
        ).prefetch_related("scan_findings").order_by("-created_at")
        for param, field in (
            ("task_id", "task_id"),
            ("finding_id", "finding_id"),
            ("endpoint_id", "endpoint_id"),
            ("target_id", "target_id"),
            ("artifact_type", "artifact_type"),
            ("classification", "classification"),
            ("capture_source", "capture_source"),
            ("redaction_status", "redaction_status"),
            ("scan_status", "scan_status"),
        ):
            value = self.request.query_params.get(param)
            if value:
                queryset = queryset.filter(**{field: value})
        requires_review = self.request.query_params.get("requires_review")
        if requires_review is not None and requires_review != "":
            queryset = queryset.filter(
                requires_review=requires_review.lower() in ("1", "true", "yes")
            )
        if self.request.query_params.get("include_purged", "").lower() not in (
            "1",
            "true",
            "yes",
        ):
            pass  # purged tombstones remain visible for audit unless filtered
        if self.request.query_params.get("exclude_purged", "").lower() in (
            "1",
            "true",
            "yes",
        ):
            queryset = queryset.filter(purged_at__isnull=True)
        return queryset

    def get_serializer_class(self):
        if self.action == "create":
            return EvidenceCreateSerializer
        return EvidenceArtifactSerializer

    def create(self, request, *args, **kwargs):
        if not can_contribute_evidence(request.user, self.engagement):
            raise PermissionDenied(
                "Only engagement leads and operators may capture evidence."
            )
        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        data = dict(serializer.validated_data)

        derived_from = None
        if data.get("derived_from"):
            derived_from = get_object_or_404(
                self.get_queryset(), id=data["derived_from"]
            )
            data["derived_from"] = derived_from

        try:
            artifact = services.create_evidence_artifact(
                engagement=self.engagement,
                data=data.get("data"),
                text=data.get("text"),
                media_type=data["media_type"],
                artifact_type=data["artifact_type"],
                classification=data["classification"],
                redaction_status=data.get("redaction_status"),
                provenance=data.get("provenance"),
                captured_by=request.user,
                capture_source=EvidenceArtifact.CaptureSource.HUMAN,
                agent_run_id=data.get("agent_run_id"),
                task_id=data.get("task_id"),
                finding_id=data.get("finding_id"),
                endpoint_id=data.get("endpoint_id"),
                target_id=data.get("target_id"),
                derived_from=derived_from,
                derivation_reason=data.get("derivation_reason", ""),
            )
        except ValidationError:
            raise
        except EvidenceStorageError as exc:
            raise ValidationError({"detail": str(exc)}) from exc

        output = EvidenceArtifactSerializer(
            artifact, context=self.get_serializer_context()
        )
        return Response(output.data, status=status.HTTP_201_CREATED)

    def update(self, request, *args, **kwargs):
        raise PermissionDenied("Evidence records are append-only and cannot be modified.")

    def partial_update(self, request, *args, **kwargs):
        raise PermissionDenied("Evidence records are append-only and cannot be modified.")

    def destroy(self, request, *args, **kwargs):
        raise PermissionDenied("Evidence records are append-only and cannot be deleted.")

    @action(detail=False, methods=["post"])
    def derive(self, request, *args, **kwargs):
        if not can_contribute_evidence(request.user, self.engagement):
            raise PermissionDenied(
                "Only engagement leads and operators may derive evidence."
            )
        serializer = EvidenceCreateSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        data = dict(serializer.validated_data)
        if not data.get("derived_from"):
            raise ValidationError({"derived_from": "This field is required."})
        original = get_object_or_404(self.get_queryset(), id=data["derived_from"])
        if not data.get("derivation_reason", "").strip():
            raise ValidationError(
                {"derivation_reason": "Derived artifacts require a reason."}
            )
        try:
            artifact = services.create_evidence_artifact(
                engagement=self.engagement,
                data=data.get("data"),
                text=data.get("text"),
                media_type=data["media_type"],
                artifact_type=data["artifact_type"],
                classification=data["classification"],
                redaction_status=data.get("redaction_status"),
                provenance=data.get("provenance"),
                captured_by=request.user,
                capture_source=EvidenceArtifact.CaptureSource.HUMAN,
                task_id=data.get("task_id", original.task_id),
                finding_id=data.get("finding_id", original.finding_id),
                endpoint_id=data.get("endpoint_id", original.endpoint_id),
                target_id=data.get("target_id", original.target_id),
                agent_run_id=data.get("agent_run_id", original.agent_run_id),
                derived_from=original,
                derivation_reason=data["derivation_reason"],
            )
        except EvidenceStorageError as exc:
            raise ValidationError({"detail": str(exc)}) from exc
        output = EvidenceArtifactSerializer(
            artifact, context=self.get_serializer_context()
        )
        return Response(output.data, status=status.HTTP_201_CREATED)

    @action(detail=True, methods=["get"])
    def verify(self, request, *args, **kwargs):
        artifact = self.get_object()
        result = services.verify_artifact_integrity(artifact)
        return Response(result)

    @action(detail=True, methods=["get"], url_path="content")
    def content(self, request, *args, **kwargs):
        artifact = self.get_object()
        if artifact.purged_at is not None:
            return Response(
                {"detail": "Evidence artifact has been purged."},
                status=status.HTTP_410_GONE,
            )
        wants_original = (
            request.query_params.get("original", "").lower()
            in ("1", "true", "yes")
            or request.query_params.get("include_original", "").lower()
            in ("1", "true", "yes")
        )
        if wants_original:
            if not can_approve_actions(request.user, self.engagement):
                raise PermissionDenied(
                    "Original evidence access requires authorized approver permission."
                )
            reason = (
                request.query_params.get("reason")
                or request.headers.get("X-Original-Access-Reason", "")
            ).strip()
            if not reason:
                raise ValidationError(
                    {"reason": "An explicit reason is required for original access."}
                )
            content, result = services.load_verified_content(artifact)
            if content is None:
                return Response(
                    {
                        "detail": "Evidence failed integrity verification.",
                        "verification": result,
                    },
                    status=status.HTTP_409_CONFLICT,
                )
            services.record_original_access(
                artifact=artifact, actor=request.user, reason=reason
            )
            redaction_header = "ORIGINAL"
            x_redacted_by = "original-access"
        else:
            content, result = services.redact_artifact_content(artifact)
            if content is None:
                return Response(
                    {
                        "detail": (
                            result.get("reason")
                            or "Evidence failed integrity verification."
                        ),
                        "verification": result,
                    },
                    status=status.HTTP_409_CONFLICT,
                )
            redaction_header = (
                "REDACTED" if result.get("redacted") else artifact.redaction_status
            )
            x_redacted_by = result.get("redacted_by", "")
        response = HttpResponse(content, content_type=artifact.media_type)
        response["X-Content-Type-Options"] = "nosniff"
        response["X-Redaction-Status"] = redaction_header
        response["X-Redaction-By"] = x_redacted_by
        response["Content-Disposition"] = (
            f'attachment; filename="{artifact.id}.bin"'
        )
        return response

    @action(detail=True, methods=["post"])
    def redact(self, request, *args, **kwargs):
        if not can_contribute_evidence(request.user, self.engagement):
            raise PermissionDenied(
                "Only engagement leads and operators may redact evidence."
            )
        serializer = EvidenceReasonSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        artifact = self.get_object()
        derived = services.create_redacted_derivative(
            artifact=artifact,
            actor=request.user,
            derivation_reason=(
                serializer.validated_data.get("derivation_reason")
                or serializer.validated_data.get("rationale")
                or serializer.validated_data.get("reason")
                or ""
            ),
        )
        output = EvidenceArtifactSerializer(
            derived, context=self.get_serializer_context()
        )
        return Response(output.data, status=status.HTTP_201_CREATED)

    @action(detail=True, methods=["post"])
    def rescan(self, request, *args, **kwargs):
        if not can_contribute_evidence(request.user, self.engagement):
            raise PermissionDenied(
                "Only engagement leads and operators may rescan evidence."
            )
        artifact = self.get_object()
        findings = services.rescan_artifact(artifact)
        artifact = self.get_queryset().get(pk=artifact.pk)
        return Response(
            {
                "artifact": EvidenceArtifactSerializer(
                    artifact, context=self.get_serializer_context()
                ).data,
                "finding_count": len(findings),
            }
        )

    @action(detail=True, methods=["post"])
    def review(self, request, *args, **kwargs):
        if not can_contribute_evidence(request.user, self.engagement):
            raise PermissionDenied(
                "Only engagement leads and operators may review evidence findings."
            )
        serializer = EvidenceReasonSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        decision = (
            serializer.validated_data.get("decision") or "ACKNOWLEDGED"
        ).upper()
        artifact = services.review_artifact_findings(
            artifact=self.get_object(),
            actor=request.user,
            decision=decision,
            rationale=(
                serializer.validated_data.get("rationale")
                or serializer.validated_data.get("reason")
                or ""
            ),
        )
        artifact = self.get_queryset().get(pk=artifact.pk)
        return Response(
            EvidenceArtifactSerializer(
                artifact, context=self.get_serializer_context()
            ).data
        )

    @action(detail=False, methods=["get"], url_path="findings")
    def findings(self, request, *args, **kwargs):
        queryset = EvidenceScanFinding.objects.filter(
            engagement=self.engagement
        ).select_related("artifact", "reviewed_by")
        status_filter = request.query_params.get("status")
        if status_filter:
            if status_filter not in EvidenceScanFinding.Status.values:
                raise ValidationError({"status": "Unknown finding status."})
            queryset = queryset.filter(status=status_filter)
        category = request.query_params.get("category")
        if category:
            queryset = queryset.filter(category=category)
        artifact_id = request.query_params.get("artifact_id") or request.query_params.get("artifact")
        if artifact_id:
            queryset = queryset.filter(artifact_id=artifact_id)
        open_only = request.query_params.get("open", "").lower() in (
            "1",
            "true",
            "yes",
        )
        if open_only:
            queryset = queryset.filter(status=EvidenceScanFinding.Status.OPEN)
        return Response(
            EvidenceScanFindingSerializer(queryset.order_by("-created_at"), many=True).data
        )

    @action(
        detail=False,
        methods=["post"],
        url_path=r"findings/(?P<finding_id>[^/.]+)/review",
    )
    def review_finding(self, request, *args, **kwargs):
        if not can_contribute_evidence(request.user, self.engagement):
            raise PermissionDenied(
                "Only engagement leads and operators may review evidence findings."
            )
        which = get_object_or_404(
            EvidenceScanFinding, id=kwargs["finding_id"], engagement=self.engagement
        )
        serializer = EvidenceReasonSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        decision = (serializer.validated_data.get("decision") or "").upper()
        mapping = {
            "ACKNOWLEDGE": EvidenceScanFinding.Status.ACKNOWLEDGED,
            "ACKNOWLEDGED": EvidenceScanFinding.Status.ACKNOWLEDGED,
            "FALSE_POSITIVE": EvidenceScanFinding.Status.FALSE_POSITIVE,
            "ACCEPT": EvidenceScanFinding.Status.ACCEPTED,
            "ACCEPTED": EvidenceScanFinding.Status.ACCEPTED,
            "RESOLVE": EvidenceScanFinding.Status.RESOLVED,
            "RESOLVED": EvidenceScanFinding.Status.RESOLVED,
        }
        if decision not in mapping:
            raise ValidationError({"decision": "Unsupported review decision."})
        rationale = (
            serializer.validated_data.get("rationale")
            or serializer.validated_data.get("reason")
            or ""
        ).strip()
        if decision in ("FALSE_POSITIVE", "ACCEPT", "ACCEPTED") and not rationale:
            raise ValidationError(
                {"rationale": "A rationale is required to dismiss or accept a finding."}
            )
        which.status = mapping[decision]
        which.review_note = rationale
        which.reviewed_by = request.user
        which.reviewed_at = timezone.now()
        which.save(
            update_fields=[
                "status",
                "review_note",
                "reviewed_by",
                "reviewed_at",
                "updated_at",
            ]
        )
        artifact = which.artifact
        artifact.requires_review = artifact.scan_findings.filter(
            status=EvidenceScanFinding.Status.OPEN
        ).exists()
        artifact.save(update_fields=["requires_review"])
        return Response(EvidenceScanFindingSerializer(which).data)

    @action(detail=True, methods=["post"])
    def purge(self, request, *args, **kwargs):
        if not can_contribute_evidence(request.user, self.engagement):
            raise PermissionDenied(
                "Only engagement leads and operators may request evidence purge."
            )
        serializer = EvidenceReasonSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        artifact = self.get_object()
        reason = (
            serializer.validated_data.get("reason")
            or serializer.validated_data.get("rationale")
            or ""
        )
        try:
            updated, purge_request, approval = services.request_or_execute_purge(
                artifact=artifact,
                actor=request.user,
                reason=reason,
                force=serializer.validated_data.get("force", False),
            )
        except services.EvidencePurgeBlocked as exc:
            # Record failed purge attempts? Service records integrity/job
            # failures; precondition blocks (hold/retention) are audited too.
            from apps.engagements.audit import record_audit_event
            from apps.engagements.models import EngagementAuditEvent

            record_audit_event(
                engagement=self.engagement,
                actor=request.user,
                action=EngagementAuditEvent.Action.EVIDENCE_PURGE_FAILED,
                target_type="evidence",
                target_id=str(artifact.id),
                summary=f"Evidence purge blocked for {artifact.id}.",
                details={"artifact_id": str(artifact.id), "reason": str(exc)},
                rationale=reason,
            )
            return Response(
                {"detail": str(exc), "blocked": True},
                status=status.HTTP_409_CONFLICT,
            )
        if approval is not None and updated.purged_at is None:
            return Response(
                {
                    "detail": (
                        "Evidence purge requires explicit human approval under "
                        "engagement evidence policy."
                    ),
                    "approval_id": str(approval.id),
                    "approval_status": approval.status,
                    "action_type": approval.action_type,
                    "expires_at": approval.expires_at.isoformat(),
                    "purge_request": EvidencePurgeRequestSerializer(
                        purge_request
                    ).data,
                },
                status=status.HTTP_409_CONFLICT,
            )
        if updated.purged_at is not None:
            updated = self.get_queryset().get(pk=updated.pk)
        return Response(
            {
                "artifact": EvidenceArtifactSerializer(
                    updated, context=self.get_serializer_context()
                ).data,
                "purge_request": EvidencePurgeRequestSerializer(purge_request).data,
            }
        )

    @action(detail=False, methods=["get"], url_path="retention")
    def retention(self, request, *args, **kwargs):
        return Response(services.retention_summary(self.engagement))

    @action(detail=False, methods=["post"], url_path="retention/run")
    def retention_run(self, request, *args, **kwargs):
        if not can_contribute_evidence(request.user, self.engagement):
            raise PermissionDenied(
                "Only engagement leads and operators may run retention purge."
            )
        serializer = EvidenceReasonSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        return Response(
            services.run_retention_purge(
                engagement=self.engagement,
                actor=request.user,
                dry_run=serializer.validated_data.get("dry_run", False),
            )
        )

    @action(detail=True, methods=["post"], url_path="legal-hold")
    def legal_hold(self, request, *args, **kwargs):
        if not can_contribute_evidence(request.user, self.engagement):
            raise PermissionDenied(
                "Only engagement leads and operators may place legal holds."
            )
        serializer = EvidenceReasonSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        reason = (
            serializer.validated_data.get("reason")
            or serializer.validated_data.get("rationale")
            or ""
        )
        hold = services.place_legal_hold(
            engagement=self.engagement,
            artifact=self.get_object(),
            actor=request.user,
            reason=reason,
            reference=serializer.validated_data.get("reference", ""),
        )
        return Response(
            EvidenceLegalHoldSerializer(hold).data,
            status=status.HTTP_201_CREATED,
        )

    @action(detail=False, methods=["get", "post"], url_path="legal-holds")
    def legal_holds(self, request, *args, **kwargs):
        if request.method == "POST":
            if not can_contribute_evidence(request.user, self.engagement):
                raise PermissionDenied(
                    "Only engagement leads and operators may place legal holds."
                )
            serializer = EvidenceReasonSerializer(data=request.data)
            serializer.is_valid(raise_exception=True)
            reason = (
                serializer.validated_data.get("reason")
                or serializer.validated_data.get("rationale")
                or ""
            )
            artifact = None
            artifact_id = request.data.get("artifact_id") or request.data.get("artifact")
            if artifact_id:
                artifact = get_object_or_404(
                    self.engagement.evidence_artifacts, id=artifact_id
                )
            hold = services.place_legal_hold(
                engagement=self.engagement,
                artifact=artifact,
                actor=request.user,
                reason=reason,
                reference=serializer.validated_data.get("reference", ""),
            )
            return Response(
                EvidenceLegalHoldSerializer(hold).data,
                status=status.HTTP_201_CREATED,
            )
        queryset = EvidenceLegalHold.objects.filter(
            engagement=self.engagement
        ).select_related("artifact", "placed_by", "released_by")
        active = request.query_params.get("active")
        if active is not None and active != "":
            queryset = queryset.filter(active=active.lower() in ("1", "true", "yes"))
        return Response(EvidenceLegalHoldSerializer(queryset, many=True).data)

    @action(
        detail=False,
        methods=["post"],
        url_path=r"legal-holds/(?P<hold_id>[^/.]+)/release",
    )
    def release_legal_hold(self, request, *args, **kwargs):
        if not can_contribute_evidence(request.user, self.engagement):
            raise PermissionDenied(
                "Only engagement leads and operators may release legal holds."
            )
        hold = get_object_or_404(
            EvidenceLegalHold, id=kwargs["hold_id"], engagement=self.engagement
        )
        serializer = EvidenceReasonSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        hold = services.release_legal_hold(
            hold=hold,
            actor=request.user,
            reason=(
                serializer.validated_data.get("reason")
                or serializer.validated_data.get("rationale")
                or ""
            ),
        )
        return Response(EvidenceLegalHoldSerializer(hold).data)

    @action(detail=False, methods=["get"], url_path="purge-requests")
    def purge_requests(self, request, *args, **kwargs):
        queryset = EvidencePurgeRequest.objects.filter(
            engagement=self.engagement
        ).select_related("artifact", "requested_by", "approval")
        artifact_id = request.query_params.get("artifact_id") or request.query_params.get("artifact")
        if artifact_id:
            queryset = queryset.filter(artifact_id=artifact_id)
        status_filter = request.query_params.get("status")
        if status_filter:
            queryset = queryset.filter(status=status_filter)
        return Response(
            EvidencePurgeRequestSerializer(queryset.order_by("-created_at"), many=True).data
        )
