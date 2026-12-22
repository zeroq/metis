from apps.accounts.permissions import (
    can_approve_actions,
    can_manage_tasks,
    has_engagement_access,
)
from apps.agents.models import AgentRun
from apps.engagements.views import EngagementChildMixin
from apps.tasks.models import Task
from rest_framework import mixins, status, viewsets
from rest_framework.decorators import action
from rest_framework.exceptions import PermissionDenied, ValidationError
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

from . import services
from .models import ApprovalRequest
from .serializers import (
    ApprovalDecisionInputSerializer,
    ApprovalRequestCreateSerializer,
    ApprovalRequestSerializer,
)


class ApprovalRequestViewSet(
    EngagementChildMixin,
    mixins.ListModelMixin,
    mixins.RetrieveModelMixin,
    mixins.CreateModelMixin,
    viewsets.GenericViewSet,
):
    serializer_class = ApprovalRequestSerializer
    permission_classes = [IsAuthenticated]

    def initial(self, request, *args, **kwargs):
        super().initial(request, *args, **kwargs)
        if not has_engagement_access(request.user, self.engagement):
            raise PermissionDenied("You do not have access to this engagement.")
        if (
            request.method not in ("GET", "HEAD", "OPTIONS")
            and self.action == "create"
            and not (
                can_manage_tasks(request.user, self.engagement)
                or can_approve_actions(request.user, self.engagement)
            )
        ):
            raise PermissionDenied(
                "Only engagement leads and operators may request approvals."
            )

    def get_queryset(self):
        queryset = self.engagement.approval_requests.select_related(
            "requested_by", "task", "agent_run", "decision", "decision__actor"
        ).order_by("-created_at")
        status_filter = self.request.query_params.get("status")
        if status_filter:
            if status_filter not in ApprovalRequest.Status.values:
                raise ValidationError({"status": "Unknown approval status."})
            queryset = queryset.filter(status=status_filter)
        action_type = self.request.query_params.get("action_type")
        if action_type:
            if action_type not in ApprovalRequest.ActionType.values:
                raise ValidationError({"action_type": "Unknown approval action type."})
            queryset = queryset.filter(action_type=action_type)
        task_id = self.request.query_params.get("task")
        if task_id:
            queryset = queryset.filter(task_id=task_id)
        agent_run_id = self.request.query_params.get("agent_run")
        if agent_run_id:
            queryset = queryset.filter(agent_run_id=agent_run_id)
        return queryset

    def get_serializer_class(self):
        if self.action == "create":
            return ApprovalRequestCreateSerializer
        return ApprovalRequestSerializer

    def create(self, request, *args, **kwargs):
        serializer = ApprovalRequestCreateSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        data = dict(serializer.validated_data)
        task = None
        if data.get("task_id"):
            task = Task.objects.filter(
                id=data["task_id"], engagement=self.engagement
            ).first()
            if task is None:
                raise ValidationError(
                    {"task_id": "Task must belong to this engagement."}
                )
        agent_run = None
        if data.get("agent_run_id"):
            agent_run = AgentRun.objects.filter(
                id=data["agent_run_id"], engagement=self.engagement
            ).first()
            if agent_run is None:
                raise ValidationError(
                    {"agent_run_id": "Agent run must belong to this engagement."}
                )
        approval = services.create_approval_request(
            engagement=self.engagement,
            actor=request.user,
            data=data,
            task=task,
            agent_run=agent_run,
        )
        output = ApprovalRequestSerializer(
            approval, context=self.get_serializer_context()
        )
        return Response(output.data, status=status.HTTP_201_CREATED)

    @action(detail=True, methods=["post"])
    def decide(self, request, *args, **kwargs):
        approval = self.get_object()
        serializer = ApprovalDecisionInputSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        data = dict(serializer.validated_data)
        updated = services.decide_approval_request(
            approval_request=approval,
            actor=request.user,
            decision=data["decision"],
            rationale=data.get("rationale", ""),
            constraints=data.get("constraints"),
        )
        output = ApprovalRequestSerializer(
            updated, context=self.get_serializer_context()
        )
        return Response(output.data)

    @action(detail=True, methods=["post"])
    def cancel(self, request, *args, **kwargs):
        approval = self.get_object()
        updated = services.cancel_approval_request(
            approval_request=approval, actor=request.user
        )
        output = ApprovalRequestSerializer(
            updated, context=self.get_serializer_context()
        )
        return Response(output.data)
