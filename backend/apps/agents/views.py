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
from . import observability, planner, provider_defaults, provider_routing
from . import secret_services
from .models import (
    AgentMessage,
    AgentRun,
    Conflict,
    EngagementPlan,
    MessageRoute,
    OrchestrationDecision,
    ProviderHealth,
    ProviderRoute,
    SecretAccessAudit,
    SecretCredential,
)
from .serializers import (
    AgentMessageCreateSerializer,
    AgentMessageReplySerializer,
    AgentMessageSerializer,
    AgentRunCancelSerializer,
    AgentRunSerializer,
    BudgetUpdateSerializer,
    ConflictResolveSerializer,
    ConflictSerializer,
    EngagementPlanCreateSerializer,
    EngagementPlanSerializer,
    MessageRouteSerializer,
    ModelPolicySerializer,
    OrchestrationDecisionSerializer,
    ProviderDefaultUpdateSerializer,
    ProviderHealthSerializer,
    ProviderRouteSerializer,
    SecretAccessAuditSerializer,
    SecretCredentialCreateSerializer,
    SecretCredentialRotateSerializer,
    SecretCredentialSerializer,
    SecretCredentialUpdateSerializer,
    SecretCredentialValidateSerializer,
)
from . import services as agent_services
from .services import (
    ACTIONABLE_MESSAGE_TYPES,
    mark_message_read,
    message_to_dict,
    record_agent_message,
    record_human_reply,
    unread_count_for_user,
)
from django.db.models import Prefetch, Q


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
                ),
                "replies",
                "inbox_states",
            )
            .order_by("-created_at", "-id")
        )
        params = self.request.query_params
        if params.get("message_type"):
            queryset = queryset.filter(message_type=params["message_type"])
        if params.get("task"):
            queryset = queryset.filter(task_id=params["task"])
        if params.get("finding"):
            queryset = queryset.filter(finding_id=params["finding"])
        if params.get("recipient_type"):
            queryset = queryset.filter(recipient_type=params["recipient_type"])
        if params.get("recipient_role"):
            queryset = queryset.filter(recipient_role=params["recipient_role"])
        if params.get("thread_id"):
            queryset = queryset.filter(thread_id=params["thread_id"])
        if params.get("agent_run"):
            queryset = queryset.filter(agent_run_id=params["agent_run"])
        if params.get("parent_message"):
            queryset = queryset.filter(parent_message_id=params["parent_message"])
        in_inbox = self.action == "inbox" or str(
            params.get("inbox", "")
        ).lower() in ("1", "true", "yes")
        if in_inbox:
            queryset = queryset.filter(
                message_type__in=ACTIONABLE_MESSAGE_TYPES
            ).exclude(sender_type=AgentMessage.SenderType.HUMAN)
            read_filter = (params.get("status") or params.get("read") or "").lower()
            user = self.request.user
            if read_filter in ("unread", "false", "0"):
                queryset = queryset.exclude(
                    Q(inbox_states__user=user, inbox_states__read_at__isnull=False)
                )
            elif read_filter in ("read", "true", "1"):
                queryset = queryset.filter(
                    inbox_states__user=user,
                    inbox_states__read_at__isnull=False,
                )
        elif params.get("read"):
            read_filter = str(params["read"]).lower()
            user = self.request.user
            if read_filter in ("true", "1", "read"):
                queryset = queryset.filter(
                    inbox_states__user=user,
                    inbox_states__read_at__isnull=False,
                )
            elif read_filter in ("false", "0", "unread"):
                queryset = queryset.exclude(
                    Q(inbox_states__user=user, inbox_states__read_at__isnull=False)
                )
        return queryset

    def list(self, request, *args, **kwargs):
        response = super().list(request, *args, **kwargs)
        if isinstance(response.data, dict) and self.engagement is not None:
            response.data["unread_count"] = unread_count_for_user(
                engagement=self.engagement, user=request.user
            )
        return response

    def inbox(self, request, *args, **kwargs):
        self.action = "inbox"
        return self.list(request, *args, **kwargs)

    def create(self, request, *args, **kwargs):
        input_serializer = AgentMessageCreateSerializer(data=request.data)
        input_serializer.is_valid(raise_exception=True)
        data = input_serializer.validated_data
        task = None
        if data.get("task_id"):
            task = self.engagement.tasks.filter(pk=data["task_id"]).first()
            if task is None:
                raise ValidationError({"task_id": "Task was not found in this engagement."})
        finding_id = data.get("finding_id")
        if finding_id:
            from apps.findings.models import Finding

            if not Finding.objects.filter(
                pk=finding_id, engagement=self.engagement
            ).exists():
                raise ValidationError(
                    {"finding_id": "Finding was not found in this engagement."}
                )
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
                finding_id=finding_id,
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

    def reply(self, request, *args, **kwargs):
        message = self.get_object()
        serializer = AgentMessageReplySerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        data = serializer.validated_data
        reply = record_human_reply(
            parent=message,
            actor=request.user,
            payload=data["payload"],
            message_type=data.get("message_type") or None,
            idempotency_key=data.get("idempotency_key") or None,
            rationale=data.get("rationale") or "",
        )
        reply = self.get_queryset().get(pk=reply.pk)
        return Response(
            AgentMessageSerializer(reply, context=self.get_serializer_context()).data,
            status=status.HTTP_201_CREATED,
        )

    def mark_read(self, request, *args, **kwargs):
        message = self.get_object()
        state = mark_message_read(message=message, user=request.user, read=True)
        return Response(
            {
                "message_id": str(message.id),
                "is_read": True,
                "read_at": state.read_at.isoformat() if state.read_at else None,
            }
        )

    def mark_unread(self, request, *args, **kwargs):
        message = self.get_object()
        state = mark_message_read(message=message, user=request.user, read=False)
        return Response(
            {
                "message_id": str(message.id),
                "is_read": False,
                "read_at": None if state.read_at is None else state.read_at.isoformat(),
            }
        )

    def thread(self, request, *args, **kwargs):
        message = self.get_object()
        queryset = self.get_queryset()
        thread_key = message.thread_id or str(message.id)
        thread_messages = queryset.filter(
            Q(pk=message.pk)
            | Q(thread_id=thread_key)
            | Q(parent_message_id=message.pk)
            | Q(parent_message__parent_message_id=message.pk)
        ).order_by("created_at", "id")
        return Response(
            {
                "root_message_id": str(message.id),
                "thread_id": message.thread_id or str(message.id),
                "messages": AgentMessageSerializer(
                    thread_messages, many=True, context=self.get_serializer_context()
                ).data,
            }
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


class ProviderDefaultsView(APIView):
    """Read/update global UI-configured model provider defaults (#63)."""

    permission_classes = [IsAuthenticated]

    def _can_manage(self, request) -> bool:
        from apps.accounts.permissions import can_manage_global_provider_defaults

        return can_manage_global_provider_defaults(request.user)

    def _resolution_context(self, request):
        engagement = None
        task = None
        slug = (request.query_params.get("engagement") or "").strip()
        if slug:
            from apps.accounts.permissions import (
                accessible_engagements,
                has_engagement_access,
            )

            engagement = get_object_or_404(
                accessible_engagements(request.user), slug=slug
            )
            if not has_engagement_access(request.user, engagement):
                raise PermissionDenied("You do not have access to this engagement.")
            task_id = (request.query_params.get("task") or "").strip()
            if task_id:
                from apps.tasks.models import Task
                from django.core.exceptions import ValidationError as DjangoValidationError

                try:
                    task = Task.objects.get(pk=task_id, engagement=engagement)
                except (Task.DoesNotExist, ValueError, DjangoValidationError):
                    raise ValidationError(
                        {"task": "Task was not found in this engagement."}
                    )
        return (
            engagement,
            task,
            (request.query_params.get("agent_role") or "").strip(),
            (request.query_params.get("capability_tier") or "").strip(),
        )

    def get(self, request):
        engagement, task, agent_role, capability_tier = self._resolution_context(
            request
        )
        return Response(
            provider_defaults.snapshot(
                can_manage=self._can_manage(request),
                engagement=engagement,
                task=task,
                agent_role=agent_role,
                capability_tier=capability_tier,
            )
        )

    def put(self, request):
        return self._update(request)

    def post(self, request):
        return self._update(request)

    def _update(self, request):
        if not self._can_manage(request):
            raise PermissionDenied(
                "Only authorized staff/operators may update global model defaults."
            )
        serializer = ProviderDefaultUpdateSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        data = serializer.validated_data
        current = provider_defaults.snapshot()["configured"]
        default_provider = data.get(
            "default_provider", current.get("default_provider", "")
        )
        default_model = data.get("default_model", current.get("default_model", ""))
        _record, changed = provider_defaults.update_global_defaults(
            actor=request.user,
            default_provider=default_provider,
            default_model=default_model,
            rationale=data.get("rationale", ""),
        )
        payload = provider_defaults.snapshot(can_manage=True)
        payload["changed"] = changed
        return Response(payload)


class ProviderRouteViewSet(viewsets.ModelViewSet):
    """Global provider/model routing rules matched by agent role or tier (#28)."""

    queryset = ProviderRoute.objects.all().order_by("priority", "created_at", "id")
    serializer_class = ProviderRouteSerializer
    permission_classes = [IsAuthenticated]

    def initial(self, request, *args, **kwargs):
        super().initial(request, *args, **kwargs)
        if request.method not in ("GET", "HEAD", "OPTIONS"):
            user = request.user
            if not (getattr(user, "is_staff", False) or getattr(user, "is_superuser", False)):
                raise PermissionDenied(
                    "Only platform administrators may modify provider routing rules."
                )


class ProviderHealthViewSet(viewsets.ReadOnlyModelViewSet):
    """Observed provider/model health for routing visibility (#28)."""

    serializer_class = ProviderHealthSerializer
    permission_classes = [IsAuthenticated]

    def get_queryset(self):
        queryset = ProviderHealth.objects.all().order_by("provider", "model")
        params = self.request.query_params
        for key in ("provider", "status"):
            if params.get(key):
                queryset = queryset.filter(**{key: params[key]})
        return queryset


class EngagementModelPolicyView(APIView):
    """Read or update explicit per-engagement model/routing policy (#28)."""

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
        return Response(
            {
                "engagement_id": str(engagement.id),
                "model_policy": engagement.model_policy or {},
            }
        )

    def put(self, request, engagement_slug):
        return self._update(request, engagement_slug)

    def post(self, request, engagement_slug):
        return self._update(request, engagement_slug)

    def _update(self, request, engagement_slug):
        engagement = self._engagement(request, engagement_slug)
        if not can_manage_engagement(request.user, engagement):
            raise PermissionDenied(
                "Only engagement leads may configure the model routing policy."
            )
        serializer = ModelPolicySerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        data = serializer.validated_data
        provider_routing.update_model_policy(
            engagement=engagement,
            actor=request.user,
            policy=data["model_policy"],
            rationale=data.get("rationale", ""),
        )
        engagement.refresh_from_db(fields=["model_policy"])
        return Response(
            {
                "engagement_id": str(engagement.id),
                "model_policy": engagement.model_policy or {},
            }
        )


class SecretCredentialViewSet(
    mixins.CreateModelMixin,
    mixins.ListModelMixin,
    mixins.RetrieveModelMixin,
    mixins.UpdateModelMixin,
    EngagementChildMixin,
    viewsets.GenericViewSet,
):
    """Engagement-scoped non-secret credential references (#31)."""

    serializer_class = SecretCredentialSerializer
    permission_classes = [IsAuthenticated]

    def initial(self, request, *args, **kwargs):
        super().initial(request, *args, **kwargs)
        if not (
            can_manage_tasks(request.user, self.engagement)
            or can_manage_engagement(request.user, self.engagement)
        ):
            raise PermissionDenied(
                "Only engagement leads and operators may manage secret credentials."
            )

    def get_queryset(self):
        queryset = (
            SecretCredential.objects.filter(engagement=self.engagement)
            .select_related("created_by", "engagement")
            .order_by("-created_at", "-id")
        )
        params = self.request.query_params
        for key in ("provider", "backend", "status"):
            if params.get(key):
                queryset = queryset.filter(**{key: params[key]})
        return queryset

    def create(self, request, *args, **kwargs):
        serializer = SecretCredentialCreateSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        data = dict(serializer.validated_data)
        try:
            credential = secret_services.register_credential(
                engagement=self.engagement,
                actor=request.user,
                correlation_id=str(request.headers.get("X-Correlation-ID", ""))[:64],
                **data,
            )
        except Exception as exc:
            from django.db import IntegrityError

            if isinstance(exc, IntegrityError):
                raise ValidationError(
                    {"name": "A credential with this provider and name already exists."}
                ) from exc
            raise
        credential = self.get_queryset().get(pk=credential.pk)
        return Response(
            SecretCredentialSerializer(
                credential, context=self.get_serializer_context()
            ).data,
            status=status.HTTP_201_CREATED,
        )

    def update(self, request, *args, **kwargs):
        credential = self.get_object()
        serializer = SecretCredentialUpdateSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        data = dict(serializer.validated_data)
        rationale = data.pop("rationale", "")
        credential = secret_services.update_credential(
            credential=credential,
            actor=request.user,
            updates=data,
            rationale=rationale,
        )
        credential = self.get_queryset().get(pk=credential.pk)
        return Response(
            SecretCredentialSerializer(
                credential, context=self.get_serializer_context()
            ).data
        )

    def partial_update(self, request, *args, **kwargs):
        return self.update(request, *args, **kwargs)

    def validate_credential(self, request, *args, **kwargs):
        credential = self.get_object()
        serializer = SecretCredentialValidateSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        credential = secret_services.validate_credential(
            credential=credential,
            actor=request.user,
            correlation_id=str(request.headers.get("X-Correlation-ID", ""))[:64],
        )
        credential = self.get_queryset().get(pk=credential.pk)
        return Response(
            SecretCredentialSerializer(
                credential, context=self.get_serializer_context()
            ).data
        )

    def rotate(self, request, *args, **kwargs):
        credential = self.get_object()
        serializer = SecretCredentialRotateSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        data = dict(serializer.validated_data)
        rationale = data.pop("rationale", "")
        credential = secret_services.rotate_credential(
            credential=credential,
            actor=request.user,
            new_secret_ref=data.get("new_secret_ref", ""),
            options=data.get("options") or None,
            rationale=rationale,
            correlation_id=str(request.headers.get("X-Correlation-ID", ""))[:64],
        )
        credential = self.get_queryset().get(pk=credential.pk)
        return Response(
            SecretCredentialSerializer(
                credential, context=self.get_serializer_context()
            ).data
        )

    def revoke(self, request, *args, **kwargs):
        credential = self.get_object()
        serializer = SecretCredentialValidateSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        credential = secret_services.revoke_credential(
            credential=credential,
            actor=request.user,
            rationale=serializer.validated_data.get("rationale", ""),
            correlation_id=str(request.headers.get("X-Correlation-ID", ""))[:64],
        )
        credential = self.get_queryset().get(pk=credential.pk)
        return Response(
            SecretCredentialSerializer(
                credential, context=self.get_serializer_context()
            ).data
        )


class SecretAccessAuditViewSet(
    EngagementChildMixin, viewsets.ReadOnlyModelViewSet
):
    """Sanitized secret access/rotation audit history (#31)."""

    serializer_class = SecretAccessAuditSerializer
    permission_classes = [IsAuthenticated]

    def initial(self, request, *args, **kwargs):
        super().initial(request, *args, **kwargs)
        from apps.accounts.permissions import can_read_audit

        if not can_read_audit(request.user, self.engagement):
            raise PermissionDenied("You do not have access to engagement audit history.")

    def get_queryset(self):
        queryset = self.engagement.secret_access_audits.select_related(
            "credential", "actor", "engagement"
        ).order_by("-created_at", "-id")
        params = self.request.query_params
        for key in ("provider", "backend", "action", "credential"):
            if params.get(key):
                queryset = queryset.filter(**{key: params[key]})
        success = params.get("success")
        if success is not None and success != "":
            queryset = queryset.filter(
                success=str(success).lower() in ("1", "true", "yes")
            )
        return queryset
