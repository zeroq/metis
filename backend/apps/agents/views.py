from apps.accounts.permissions import has_engagement_access
from apps.engagements.views import EngagementChildMixin
from rest_framework import viewsets
from rest_framework.exceptions import PermissionDenied
from rest_framework.permissions import IsAuthenticated

from .models import OrchestrationDecision
from .serializers import AgentMessageSerializer, OrchestrationDecisionSerializer


class AgentMessageViewSet(EngagementChildMixin, viewsets.ReadOnlyModelViewSet):
    """Read-only structured message log for an engagement."""

    serializer_class = AgentMessageSerializer
    permission_classes = [IsAuthenticated]

    def initial(self, request, *args, **kwargs):
        super().initial(request, *args, **kwargs)
        if not has_engagement_access(request.user, self.engagement):
            raise PermissionDenied("You do not have access to this engagement.")

    def get_queryset(self):
        queryset = self.engagement.agent_messages.select_related(
            "sender_actor", "task", "agent_run"
        ).order_by("-created_at", "-id")
        message_type = self.request.query_params.get("message_type")
        if message_type:
            queryset = queryset.filter(message_type=message_type)
        task_id = self.request.query_params.get("task")
        if task_id:
            queryset = queryset.filter(task_id=task_id)
        return queryset


class OrchestrationDecisionViewSet(EngagementChildMixin, viewsets.ReadOnlyModelViewSet):
    """Read-only audit view of autonomous orchestration transitions (#43)."""

    serializer_class = OrchestrationDecisionSerializer
    permission_classes = [IsAuthenticated]

    def initial(self, request, *args, **kwargs):
        super().initial(request, *args, **kwargs)
        if not has_engagement_access(request.user, self.engagement):
            raise PermissionDenied("You do not have access to this engagement.")

    def get_queryset(self):
        queryset = self.engagement.orchestration_decisions.select_related("task").order_by(
            "-created_at", "-id"
        )
        action = self.request.query_params.get("action")
        if action:
            queryset = queryset.filter(action=action)
        task_id = self.request.query_params.get("task")
        if task_id:
            queryset = queryset.filter(task_id=task_id)
        return queryset
