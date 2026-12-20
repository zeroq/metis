import base64
import binascii

from apps.accounts.permissions import (
    accessible_engagements,
    can_contribute_evidence,
    can_read_evidence,
)
from django.http import HttpResponse
from django.shortcuts import get_object_or_404
from rest_framework import serializers, status
from rest_framework.decorators import action
from rest_framework.exceptions import PermissionDenied, ValidationError
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.viewsets import GenericViewSet, mixins

from . import services
from .models import EvidenceArtifact
from .storage import EvidenceStorageError


class EvidenceArtifactSerializer(serializers.ModelSerializer):
    captured_by = serializers.SlugRelatedField(slug_field="username", read_only=True)
    tool_invocation = serializers.UUIDField(
        source="tool_invocation_id", read_only=True
    )
    derived_from = serializers.UUIDField(source="derived_from_id", read_only=True)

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
        ).order_by("-created_at")
        for param, field in (
            ("task_id", "task_id"),
            ("finding_id", "finding_id"),
            ("endpoint_id", "endpoint_id"),
            ("target_id", "target_id"),
            ("artifact_type", "artifact_type"),
            ("classification", "classification"),
            ("capture_source", "capture_source"),
        ):
            value = self.request.query_params.get(param)
            if value:
                queryset = queryset.filter(**{field: value})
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
        content, result = services.load_verified_content(artifact)
        if content is None:
            return Response(
                {"detail": "Evidence failed integrity verification.", "verification": result},
                status=status.HTTP_409_CONFLICT,
            )
        response = HttpResponse(content, content_type=artifact.media_type)
        response["X-Content-Type-Options"] = "nosniff"
        response["Content-Disposition"] = (
            f'attachment; filename="{artifact.id}.bin"'
        )
        return response
