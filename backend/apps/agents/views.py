from apps.accounts.permissions import (
    can_manage_engagement,
    can_manage_tasks,
    has_engagement_access,
)
from apps.engagements.views import EngagementChildMixin
from django.shortcuts import get_object_or_404
from rest_framework import mixins, status, viewsets
from rest_framework.exceptions import PermissionDenied, ValidationError
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

from . import conflicts as conflict_services
from . import observability, planner
from .models import (
    AgentMessage,
    AgentRun,
    Conflict,
    EngagementPlan,
    MessageRoute,
    OrchestrationDecision,
)
from .serializers import (
    AgentMessageCreateSerializer,
    AgentMessageSerializer,
    AgentRunCancelSerializer,
    AgentRunSerializer,
    BudgetUpdateSerializer,
    ConflictResolveSerializer,
    ConflictSerializer,
    EngagementPlanCreateSerializer,
    EngagementPlanSerializer,
    MessageRouteSerializer,
    OrchestrationDecisionSerializer,
)
from .services import message_to_dict, record_agent_message
from django.db.models import Prefetch


class AgentMessageViewSet(
    mixins.CreateModelMixin,
    mixins.ListModelMixin,
    mixins.RetrieveModelMixin,
    EngagementChildMixin,
    viewsets.GenericViewSet,
):
    """Structured collaboration messages: list/retrieve and human-authored send."""

    serializer_class = AgentMessageSerializer
    permission_classes = [IsAuthenticated]

    def initial(self, request, *args, **kwargs):
        super().initial(request, *args, **kwargs)
        if not has_engagement_access(request.user, self.engagement):
            raise PermissionDenied("You do not have access to this engagement.")

    def get_queryset(self):
        queryset = (
            self.engagement.agent_messages.select_related(
                "sender_actor", "task", "agent_run", "parent_message"
            )
            .prefetch_related(
                Prefetch(
                    "routes",
                    queryset=MessageRoute.objects.select_related("task").order_by(
                        "created_at", "id"
                    ),
                )
            )
            .order_by("-created_at", "-id")
        )
        params = self.request.query_params
        if params.get("message_type"):
            queryset = queryset.filter(message_type=params["message_type"])
        if params.get("task"):
            queryset = queryset.filter(task_id=params["task"])
        if params.get("recipient_type"):
            queryset = queryset.filter(recipient_type=params["recipient_type"])
        if params.get("recipient_role"):
            queryset = queryset.filter(recipient_role=params["recipient_role"])
        if params.get("thread_id"):
            queryset = queryset.filter(thread_id=params["thread_id"])
        if params.get("agent_run"):
            queryset = queryset.filter(agent_run_id=params["agent_run"])
        return queryset

    def create(self, request, *args, **kwargs):
        input_serializer = AgentMessageCreateSerializer(data=request.data)
        input_serializer.is_valid(raise_exception=True)
        data = input_serializer.validated_data
        task = None
        if data.get("task_id"):
            task = self.engagement.tasks.filter(pk=data["task_id"]).first()
            if task is None:
                raise ValidationError({"task_id": "Task was not found in this engagement."})
        parent = None
        if data.get("parent_message_id"):
            parent = self.engagement.agent_messages.filter(
                pk=data["parent_message_id"]
            ).first()
            if parent is None:
                raise ValidationError(
                    {"parent_message_id": "Parent message was not found in this engagement."}
                )
        try:
            message = record_agent_message(
                engagement=self.engagement,
                message_type=data["message_type"],
                payload=data["payload"],
                schema_version=data["schema_version"],
                task=task,
                finding_id=data.get("finding_id"),
                sender_type=AgentMessage.SenderType.HUMAN,
                sender_actor=request.user,
                sender_name=request.user.get_username(),
                recipient_type=data["recipient_type"],
                recipient=data["recipient"],
                recipient_role=data["recipient_role"],
                thread_id=data["thread_id"],
                mentions=data["mentions"],
                parent_message=parent,
                correlation_id=data.get("correlation_id") or None,
                dedupe=bool(data.get("correlation_id")),
            )
        except ValidationError:
            raise
        message = self.get_queryset().get(pk=message.pk)
        return Response(
            AgentMessageSerializer(message).data, status=status.HTTP_201_CREATED
        )


class MessageRouteViewSet(EngagementChildMixin, viewsets.ReadOnlyModelViewSet):
    """Read-only routing log for structured collaboration messages (#30)."""

    serializer_class = MessageRouteSerializer
    permission_classes = [IsAuthenticated]

    def initial(self, request, *args, **kwargs):
        super().initial(request, *args, **kwargs)
        if not has_engagement_access(request.user, self.engagement):
            raise PermissionDenied("You do not have access to this engagement.")

    def get_queryset(self):
        queryset = self.engagement.message_routes.select_related(
            "message", "task"
        ).order_by("-created_at", "-id")
        params = self.request.query_params
        for key in ("recipient_type", "recipient", "status", "message", "task"):
            if params.get(key):
                queryset = queryset.filter(**{key: params[key]})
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


class AgentRunViewSet(EngagementChildMixin, viewsets.ReadOnlyModelViewSet):
    """Operator observability for agent runs with cancel/requeue controls (#29)."""

    serializer_class = AgentRunSerializer
    permission_classes = [IsAuthenticated]

    def initial(self, request, *args, **kwargs):
        super().initial(request, *args, **kwargs)
        if not has_engagement_access(request.user, self.engagement):
            raise PermissionDenied("You do not have access to this engagement.")

    def get_queryset(self):
        queryset = self.engagement.agent_runs.select_related("task", "engagement").order_by(
            "-created_at", "-id"
        )
        params = self.request.query_params
        for key in ("status", "task", "agent_id", "agent_role", "provider", "model"):
            if params.get(key):
                queryset = queryset.filter(**{key: params[key]})
        return queryset

    def get_serializer_context(self):
        context = super().get_serializer_context()
        context["include_timeline"] = self.action == "retrieve"
        context["include_stream"] = self.action == "retrieve" or bool(
            self.request.query_params.get("include_stream")
        )
        return context

    def retrieve(self, request, *args, **kwargs):
        run = self.get_object()
        return Response(
            AgentRunSerializer(
                run,
                context={
                    **self.get_serializer_context(),
                    "include_timeline": True,
                    "include_stream": True,
                },
            ).data
        )

    def cancel(self, request, *args, **kwargs):
        if not can_manage_tasks(request.user, self.engagement):
            raise PermissionDenied(
                "Only engagement leads and operators may cancel agent runs."
            )
        run = self.get_object()
        serializer = AgentRunCancelSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        run = observability.cancel_run_control(
            run_id=run.id,
            actor=request.user,
            rationale=serializer.validated_data.get("rationale", ""),
        )
        run = self.get_queryset().get(pk=run.pk)
        return Response(
            AgentRunSerializer(
                run,
                context={
                    **self.get_serializer_context(),
                    "include_timeline": True,
                    "include_stream": True,
                },
            ).data
        )

    def requeue(self, request, *args, **kwargs):
        if not can_manage_tasks(request.user, self.engagement):
            raise PermissionDenied(
                "Only engagement leads and operators may requeue agent runs."
            )
        run = self.get_object()
        serializer = AgentRunCancelSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        result = observability.requeue_run_control(
            run_id=run.id,
            actor=request.user,
            rationale=serializer.validated_data.get("rationale", ""),
        )
        run = self.get_queryset().get(pk=result["run"].pk)
        task = result["task"]
        return Response(
            {
                "run": AgentRunSerializer(
                    run,
                    context={
                        **self.get_serializer_context(),
                        "include_timeline": True,
                        "include_stream": True,
                    },
                ).data,
                "task_id": str(task.id),
                "task_status": task.status,
                "attempt_count": task.attempt_count,
                "next_attempt": result["next_attempt"],
            },
            status=status.HTTP_200_OK,
        )

    def timeline(self, request, *args, **kwargs):
        run = self.get_object()
        return Response({"run_id": str(run.id), "timeline": observability.run_timeline(run)})


class AgentBudgetView(APIView):
    """Read or update the engagement token/cost budget and alert status (#29)."""

    permission_classes = [IsAuthenticated]

    def _engagement(self, request, engagement_slug):
        from apps.accounts.permissions import accessible_engagements

        return get_object_or_404(
            accessible_engagements(request.user), slug=engagement_slug
        )

    def get(self, request, engagement_slug):
        engagement = self._engagement(request, engagement_slug)
        if not has_engagement_access(request.user, engagement):
            raise PermissionDenied("You do not have access to this engagement.")
        return Response(observability.budget_snapshot(engagement))

    def put(self, request, engagement_slug):
        return self._update(request, engagement_slug)

    def post(self, request, engagement_slug):
        return self._update(request, engagement_slug)

    def _update(self, request, engagement_slug):
        engagement = self._engagement(request, engagement_slug)
        if not (
            can_manage_tasks(request.user, engagement)
            or can_manage_engagement(request.user, engagement)
        ):
            raise PermissionDenied(
                "Only engagement leads and operators may configure budgets."
            )
        serializer = BudgetUpdateSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        data = dict(serializer.validated_data)
        rationale = data.pop("rationale", "")
        observability.update_budget(
            engagement=engagement,
            actor=request.user,
            data=data,
            rationale=rationale,
        )
        return Response(observability.budget_snapshot(engagement))


class AgentObservabilityView(APIView):
    """Aggregated run, usage, cost, latency, and risk metrics (#29)."""

    permission_classes = [IsAuthenticated]

    def get(self, request, engagement_slug):
        from apps.accounts.permissions import accessible_engagements

        engagement = get_object_or_404(
            accessible_engagements(request.user), slug=engagement_slug
        )
        if not has_engagement_access(request.user, engagement):
            raise PermissionDenied("You do not have access to this engagement.")
        return Response(observability.observability_summary(engagement))


class EngagementPlanViewSet(
    mixins.CreateModelMixin,
    mixins.ListModelMixin,
    mixins.RetrieveModelMixin,
    EngagementChildMixin,
    viewsets.GenericViewSet,
):
    """Create/list dependency-aware engagement plans (#30)."""

    serializer_class = EngagementPlanSerializer
    permission_classes = [IsAuthenticated]

    def initial(self, request, *args, **kwargs):
        super().initial(request, *args, **kwargs)
        if not has_engagement_access(request.user, self.engagement):
            raise PermissionDenied("You do not have access to this engagement.")

    def get_queryset(self):
        queryset = (
            self.engagement.agent_plans.select_related("created_by")
            .prefetch_related("steps__task")
            .order_by("-created_at", "-id")
        )
        status_filter = self.request.query_params.get("status")
        if status_filter:
            queryset = queryset.filter(status=status_filter)
        return queryset

    def create(self, request, *args, **kwargs):
        if not can_manage_tasks(request.user, self.engagement):
            raise PermissionDenied(
                "Only engagement leads and operators may create plans."
            )
        serializer = EngagementPlanCreateSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        data = serializer.validated_data
        plan, created = planner.create_plan(
            engagement=self.engagement,
            actor=request.user,
            objective=data["objective"],
            steps=data["steps"],
            idempotency_key=data.get("idempotency_key"),
            metadata=data.get("metadata") or {},
        )
        plan = self.get_queryset().get(pk=plan.pk)
        return Response(
            EngagementPlanSerializer(plan).data,
            status=status.HTTP_201_CREATED if created else status.HTTP_200_OK,
        )


class ConflictViewSet(EngagementChildMixin, viewsets.ReadOnlyModelViewSet):
    """Detected conflicting observations/challenges and resolution workflow (#30)."""

    serializer_class = ConflictSerializer
    permission_classes = [IsAuthenticated]

    def initial(self, request, *args, **kwargs):
        super().initial(request, *args, **kwargs)
        if not has_engagement_access(request.user, self.engagement):
            raise PermissionDenied("You do not have access to this engagement.")

    def get_queryset(self):
        queryset = self.engagement.conflicts.select_related(
            "finding", "source_message", "escalation_approval", "resolved_by"
        ).order_by("-created_at", "-id")
        for key in ("status", "kind", "finding"):
            if self.request.query_params.get(key):
                queryset = queryset.filter(**{key: self.request.query_params[key]})
        return queryset

    def resolve(self, request, *args, **kwargs):
        conflict = self.get_object()
        serializer = ConflictResolveSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        data = serializer.validated_data
        conflict = conflict_services.resolve_conflict(
            conflict=conflict,
            actor=request.user,
            resolution=data["resolution"],
            status=data["status"],
            rationale=data.get("rationale", ""),
        )
        conflict = self.get_queryset().get(pk=conflict.pk)
        return Response(ConflictSerializer(conflict).data)
