from apps.accounts.permissions import can_manage_tasks
from apps.engagements.views import EngagementChildMixin
from rest_framework import mixins, status, viewsets
from rest_framework.decorators import action
from rest_framework.exceptions import PermissionDenied, ValidationError
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

from . import services
from .models import Task
from .serializers import (
    TaskCreateSerializer,
    TaskRerunSerializer,
    TaskSerializer,
    TaskUpdateSerializer,
)


class TaskViewSet(
    EngagementChildMixin,
    mixins.ListModelMixin,
    mixins.RetrieveModelMixin,
    mixins.CreateModelMixin,
    mixins.UpdateModelMixin,
    viewsets.GenericViewSet,
):
    serializer_class = TaskSerializer
    permission_classes = [IsAuthenticated]

    def initial(self, request, *args, **kwargs):
        super().initial(request, *args, **kwargs)
        if request.method not in ("GET", "HEAD", "OPTIONS") and not can_manage_tasks(
            request.user, self.engagement
        ):
            raise PermissionDenied(
                "Only engagement leads and operators may manage tasks."
            )

    def get_queryset(self):
        queryset = self.engagement.tasks.select_related(
            "owner", "created_by"
        ).prefetch_related("depends_on", "agent_runs").order_by("-updated_at", "-created_at")
        status_filter = self.request.query_params.get("status")
        if status_filter:
            if status_filter not in Task.Status.values:
                raise ValidationError({"status": "Unknown task status."})
            queryset = queryset.filter(status=status_filter)
        return queryset

    def get_serializer_class(self):
        if self.action == "create":
            return TaskCreateSerializer
        if self.action in ("update", "partial_update"):
            return TaskUpdateSerializer
        return TaskSerializer

    def create(self, request, *args, **kwargs):
        serializer = TaskCreateSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        task = services.create_task(
            engagement=self.engagement,
            actor=request.user,
            data=serializer.validated_data,
        )
        output = TaskSerializer(task, context=self.get_serializer_context())
        return Response(output.data, status=status.HTTP_201_CREATED)

    @action(detail=True, methods=["post"], url_path="rerun")
    def rerun(self, request, *args, **kwargs):
        """Queue a failed, cancelled, or completed task for a new attempt."""
        task = self.get_object()
        serializer = TaskRerunSerializer(data=request.data or {})
        serializer.is_valid(raise_exception=True)
        updated = services.rerun_task(
            task=task,
            actor=request.user,
            rationale=serializer.validated_data.get("rationale", ""),
        )
        output = TaskSerializer(updated, context=self.get_serializer_context())
        return Response(output.data, status=status.HTTP_200_OK)

    def update(self, request, *args, **kwargs):
        partial = kwargs.pop("partial", False)
        task = self.get_object()
        serializer = TaskUpdateSerializer(
            instance=task, data=request.data, partial=partial
        )
        serializer.is_valid(raise_exception=True)
        validated = dict(serializer.validated_data)
        rationale = validated.pop("rationale", "")
        updated = services.update_task(
            task=task,
            actor=request.user,
            changes=validated,
            rationale=rationale,
        )
        output = TaskSerializer(updated, context=self.get_serializer_context())
        return Response(output.data)
