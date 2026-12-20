from apps.accounts.permissions import (
    can_manage_findings,
    can_review_findings,
    has_engagement_access,
)
from apps.engagements.views import EngagementChildMixin
from apps.targets.models import Endpoint, Target
from django.shortcuts import get_object_or_404
from rest_framework import mixins, status, viewsets
from rest_framework.decorators import action
from rest_framework.exceptions import PermissionDenied, ValidationError
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

from . import services
from .models import Finding, FindingChallenge
from .serializers import (
    FindingChallengeInputSerializer,
    FindingChallengeResolveSerializer,
    FindingChallengeSerializer,
    FindingCreateSerializer,
    FindingSerializer,
    FindingTransitionInputSerializer,
    FindingTransitionSerializer,
    FindingUpdateSerializer,
)


class FindingViewSet(
    EngagementChildMixin,
    mixins.ListModelMixin,
    mixins.RetrieveModelMixin,
    mixins.CreateModelMixin,
    mixins.UpdateModelMixin,
    viewsets.GenericViewSet,
):
    serializer_class = FindingSerializer
    permission_classes = [IsAuthenticated]

    def initial(self, request, *args, **kwargs):
        super().initial(request, *args, **kwargs)
        if not has_engagement_access(request.user, self.engagement):
            raise PermissionDenied("You do not have access to this engagement.")
        if request.method not in ("GET", "HEAD", "OPTIONS") and not (
            can_manage_findings(request.user, self.engagement)
            or can_review_findings(request.user, self.engagement)
        ):
            raise PermissionDenied("You do not have access to modify findings.")

    def get_queryset(self):
        queryset = (
            self.engagement.findings.select_related(
                "target", "endpoint", "reported_by", "reviewed_by", "duplicate_of"
            )
            .prefetch_related(
                "tasks",
                "transitions__actor",
                "challenges__raised_by",
                "challenges__resolved_by",
            )
            .order_by("-created_at")
        )
        choice_fields = {
            "status": Finding.Status.values,
            "severity": Finding.Severity.values,
            "confidence": Finding.Confidence.values,
        }
        for param, choices in choice_fields.items():
            value = self.request.query_params.get(param)
            if value:
                if value not in choices:
                    raise ValidationError({param: f"Unknown {param}."})
                queryset = queryset.filter(**{param: value})
        target_id = self.request.query_params.get("target")
        if target_id:
            queryset = queryset.filter(target_id=target_id)
        endpoint_id = self.request.query_params.get("endpoint")
        if endpoint_id:
            queryset = queryset.filter(endpoint_id=endpoint_id)
        task_id = self.request.query_params.get("task")
        if task_id:
            queryset = queryset.filter(tasks__id=task_id).distinct()
        return queryset

    def get_serializer_class(self):
        if self.action == "create":
            return FindingCreateSerializer
        if self.action in ("update", "partial_update"):
            return FindingUpdateSerializer
        return FindingSerializer

    def _resolve_create_links(self, data: dict) -> dict:
        target = None
        endpoint = None
        if data.get("target_id"):
            target = Target.objects.filter(
                id=data["target_id"], engagement=self.engagement
            ).first()
            if target is None:
                raise ValidationError(
                    {"target_id": "Target must belong to this engagement."}
                )
        if data.get("endpoint_id"):
            endpoint = Endpoint.objects.filter(
                id=data["endpoint_id"], engagement=self.engagement
            ).first()
            if endpoint is None:
                raise ValidationError(
                    {"endpoint_id": "Endpoint must belong to this engagement."}
                )
        duplicate_of = None
        if data.get("duplicate_of_id"):
            duplicate_of = Finding.objects.filter(
                id=data["duplicate_of_id"], engagement=self.engagement
            ).first()
            if duplicate_of is None:
                raise ValidationError(
                    {
                        "duplicate_of_id": "Duplicate finding must belong to this engagement."
                    }
                )
        data["target"] = target
        data["endpoint"] = endpoint
        data["duplicate_of"] = duplicate_of
        return data

    def create(self, request, *args, **kwargs):
        serializer = FindingCreateSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        data = self._resolve_create_links(dict(serializer.validated_data))
        finding = services.create_finding(
            engagement=self.engagement, actor=request.user, data=data
        )
        output = FindingSerializer(finding, context=self.get_serializer_context())
        return Response(output.data, status=status.HTTP_201_CREATED)

    def update(self, request, *args, **kwargs):
        partial = kwargs.pop("partial", False)
        finding = self.get_object()
        serializer = FindingUpdateSerializer(data=request.data, partial=partial)
        serializer.is_valid(raise_exception=True)
        data = dict(serializer.validated_data)
        rationale = data.pop("rationale", "")
        updated = services.update_finding(
            finding=finding, actor=request.user, changes=data, rationale=rationale
        )
        output = FindingSerializer(updated, context=self.get_serializer_context())
        return Response(output.data)

    @action(detail=True, methods=["post"])
    def transition(self, request, *args, **kwargs):
        finding = self.get_object()
        serializer = FindingTransitionInputSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        data = dict(serializer.validated_data)
        duplicate_of = None
        if data.get("duplicate_of_id"):
            duplicate_of = Finding.objects.filter(
                id=data["duplicate_of_id"], engagement=self.engagement
            ).first()
            if duplicate_of is None:
                raise ValidationError(
                    {
                        "duplicate_of_id": "Duplicate finding must belong to this engagement."
                    }
                )
        updated = services.transition_finding(
            finding=finding,
            actor=request.user,
            to_status=data["status"],
            rationale=data.get("rationale", ""),
            duplicate_of=duplicate_of,
        )
        output = FindingSerializer(updated, context=self.get_serializer_context())
        return Response(output.data)

    @action(detail=True, methods=["get"], url_path="transitions")
    def transitions(self, request, *args, **kwargs):
        finding = self.get_object()
        rows = finding.transitions.select_related("actor").order_by("-created_at", "-id")
        return Response(
            FindingTransitionSerializer(rows, many=True).data
        )

    @action(detail=True, methods=["get", "post"], url_path="challenges")
    def challenges(self, request, *args, **kwargs):
        finding = self.get_object()
        if request.method == "GET":
            rows = finding.challenges.select_related(
                "raised_by", "resolved_by"
            ).order_by("-created_at", "-id")
            return Response(FindingChallengeSerializer(rows, many=True).data)
        serializer = FindingChallengeInputSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        data = dict(serializer.validated_data)
        challenge = services.create_finding_challenge(
            finding=finding,
            actor=request.user,
            message=data["message"],
            kind=data.get("kind", FindingChallenge.Kind.CHALLENGE),
            agent_name=data.get("agent_name", ""),
            agent_run_id=data.get("agent_run_id"),
        )
        output = FindingChallengeSerializer(
            challenge, context=self.get_serializer_context()
        )
        return Response(output.data, status=status.HTTP_201_CREATED)

    @action(
        detail=True,
        methods=["post"],
        url_path=r"challenges/(?P<challenge_id>[^/.]+)/resolve",
    )
    def resolve_challenge(self, request, challenge_id=None, *args, **kwargs):
        finding = self.get_object()
        challenge = get_object_or_404(
            FindingChallenge, id=challenge_id, finding=finding
        )
        serializer = FindingChallengeResolveSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        data = dict(serializer.validated_data)
        updated = services.resolve_finding_challenge(
            challenge=challenge,
            actor=request.user,
            resolution=data["resolution"],
            status=data.get("status", FindingChallenge.Status.RESOLVED),
        )
        output = FindingChallengeSerializer(
            updated, context=self.get_serializer_context()
        )
        return Response(output.data)
