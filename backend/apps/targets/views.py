from apps.accounts.permissions import (
    can_manage_targets,
    has_engagement_access,
)
from apps.engagements.views import EngagementChildMixin
from rest_framework import mixins, status, viewsets
from rest_framework.exceptions import PermissionDenied, ValidationError
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

from . import services
from .models import Endpoint, Target
from .serializers import (
    EndpointDiscoverSerializer,
    EndpointSerializer,
    EndpointUpdateSerializer,
    TargetDiscoverSerializer,
    TargetSerializer,
    TargetUpdateSerializer,
)


class TargetViewSet(
    EngagementChildMixin,
    mixins.ListModelMixin,
    mixins.RetrieveModelMixin,
    mixins.CreateModelMixin,
    mixins.UpdateModelMixin,
    viewsets.GenericViewSet,
):
    serializer_class = TargetSerializer
    permission_classes = [IsAuthenticated]

    def initial(self, request, *args, **kwargs):
        super().initial(request, *args, **kwargs)
        if not has_engagement_access(request.user, self.engagement):
            raise PermissionDenied("You do not have access to this engagement.")
        if request.method not in ("GET", "HEAD", "OPTIONS") and not can_manage_targets(
            request.user, self.engagement
        ):
            raise PermissionDenied(
                "Only engagement leads and operators may manage targets."
            )

    def get_queryset(self):
        queryset = (
            self.engagement.targets.select_related("discovered_by")
            .prefetch_related("tasks")
            .order_by("-last_seen_at", "-created_at")
        )
        kind = self.request.query_params.get("kind")
        if kind:
            if kind not in Target.Kind.values:
                raise ValidationError({"kind": "Unknown target kind."})
            queryset = queryset.filter(kind=kind)
        validation = self.request.query_params.get("validation_status")
        if validation:
            if validation not in Target.ValidationStatus.values:
                raise ValidationError({"validation_status": "Unknown validation status."})
            queryset = queryset.filter(validation_status=validation)
        task = self.request.query_params.get("task")
        if task:
            queryset = queryset.filter(tasks__id=task).distinct()
        return queryset

    def get_serializer_class(self):
        if self.action == "create":
            return TargetDiscoverSerializer
        if self.action in ("update", "partial_update"):
            return TargetUpdateSerializer
        return TargetSerializer

    def create(self, request, *args, **kwargs):
        serializer = TargetDiscoverSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        target, created = services.discover_target(
            engagement=self.engagement,
            actor=request.user,
            data=dict(serializer.validated_data),
        )
        output = TargetSerializer(target, context=self.get_serializer_context())
        return Response(
            output.data,
            status=status.HTTP_201_CREATED if created else status.HTTP_200_OK,
        )

    def update(self, request, *args, **kwargs):
        partial = kwargs.pop("partial", False)
        target = self.get_object()
        serializer = TargetUpdateSerializer(
            data=request.data, partial=partial
        )
        serializer.is_valid(raise_exception=True)
        updated = services.update_target(
            target=target, actor=request.user, changes=dict(serializer.validated_data)
        )
        output = TargetSerializer(updated, context=self.get_serializer_context())
        return Response(output.data)


class EndpointViewSet(
    EngagementChildMixin,
    mixins.ListModelMixin,
    mixins.RetrieveModelMixin,
    mixins.CreateModelMixin,
    mixins.UpdateModelMixin,
    viewsets.GenericViewSet,
):
    serializer_class = EndpointSerializer
    permission_classes = [IsAuthenticated]

    def initial(self, request, *args, **kwargs):
        super().initial(request, *args, **kwargs)
        if not has_engagement_access(request.user, self.engagement):
            raise PermissionDenied("You do not have access to this engagement.")
        if request.method not in ("GET", "HEAD", "OPTIONS") and not can_manage_targets(
            request.user, self.engagement
        ):
            raise PermissionDenied(
                "Only engagement leads and operators may manage endpoints."
            )

    def get_queryset(self):
        queryset = (
            self.engagement.endpoints.select_related("target", "discovered_by")
            .prefetch_related("tasks")
            .order_by("-last_seen_at", "-created_at")
        )
        target_id = self.request.query_params.get("target")
        if target_id:
            queryset = queryset.filter(target_id=target_id)
        method = self.request.query_params.get("method")
        if method:
            queryset = queryset.filter(method=method.upper())
        validation = self.request.query_params.get("validation_status")
        if validation:
            if validation not in Endpoint.ValidationStatus.values:
                raise ValidationError({"validation_status": "Unknown validation status."})
            queryset = queryset.filter(validation_status=validation)
        task = self.request.query_params.get("task")
        if task:
            queryset = queryset.filter(tasks__id=task).distinct()
        return queryset

    def get_serializer_class(self):
        if self.action == "create":
            return EndpointDiscoverSerializer
        if self.action in ("update", "partial_update"):
            return EndpointUpdateSerializer
        return EndpointSerializer

    def create(self, request, *args, **kwargs):
        serializer = EndpointDiscoverSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        endpoint, created = services.discover_endpoint(
            engagement=self.engagement,
            actor=request.user,
            data=dict(serializer.validated_data),
        )
        output = EndpointSerializer(endpoint, context=self.get_serializer_context())
        return Response(
            output.data,
            status=status.HTTP_201_CREATED if created else status.HTTP_200_OK,
        )

    def update(self, request, *args, **kwargs):
        partial = kwargs.pop("partial", False)
        endpoint = self.get_object()
        serializer = EndpointUpdateSerializer(
            data=request.data, partial=partial
        )
        serializer.is_valid(raise_exception=True)
        updated = services.update_endpoint(
            endpoint=endpoint,
            actor=request.user,
            changes=dict(serializer.validated_data),
        )
        output = EndpointSerializer(updated, context=self.get_serializer_context())
        return Response(output.data)
