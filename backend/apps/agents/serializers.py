from rest_framework import serializers

from .models import (
    AgentMessage,
    AgentRun,
    BudgetAlert,
    Conflict,
    EngagementPlan,
    MessageRoute,
    OrchestrationDecision,
    PlanStep,
)
from .observability import run_timeline


class AgentMessageSerializer(serializers.ModelSerializer):
    engagement_id = serializers.UUIDField(read_only=True)
    task_id = serializers.UUIDField(read_only=True)
    agent_run_id = serializers.UUIDField(read_only=True)
    sender_actor = serializers.SlugRelatedField(slug_field="username", read_only=True)
    sender = serializers.CharField(source="sender_name", read_only=True)
    parent_message_id = serializers.UUIDField(read_only=True)
    routes = serializers.SerializerMethodField()

    def get_routes(self, obj):
        routes = getattr(obj, "_prefetched_objects_cache", {}).get("routes")
        if routes is None:
            routes = obj.routes.all()
        return [
            {
                "id": str(route.id),
                "recipient_type": route.recipient_type,
                "recipient": route.recipient,
                "status": route.status,
                "reason": route.reason,
                "task_id": str(route.task_id) if route.task_id else None,
                "dispatched_at": route.dispatched_at.isoformat()
                if route.dispatched_at
                else None,
            }
            for route in routes
        ]

    class Meta:
        model = AgentMessage
        fields = [
            "id",
            "engagement_id",
            "task_id",
            "finding_id",
            "agent_run_id",
            "sender_type",
            "sender_actor",
            "sender",
            "recipient_type",
            "recipient",
            "recipient_role",
            "thread_id",
            "mentions",
            "parent_message_id",
            "message_type",
            "schema_version",
            "payload",
            "routes",
            "correlation_id",
            "created_at",
        ]
        read_only_fields = fields


class AgentMessageCreateSerializer(serializers.Serializer):
    message_type = serializers.CharField(max_length=32)
    payload = serializers.DictField(default=dict)
    schema_version = serializers.IntegerField(min_value=1, default=1)
    task_id = serializers.UUIDField(required=False, allow_null=True)
    finding_id = serializers.UUIDField(required=False, allow_null=True)
    recipient_type = serializers.CharField(max_length=16, required=False, default="BROADCAST")
    recipient = serializers.CharField(max_length=160, required=False, allow_blank=True, default="")
    recipient_role = serializers.CharField(
        max_length=40, required=False, allow_blank=True, default=""
    )
    thread_id = serializers.CharField(max_length=64, required=False, allow_blank=True, default="")
    mentions = serializers.ListField(
        child=serializers.CharField(max_length=80), required=False, default=list
    )
    parent_message_id = serializers.UUIDField(required=False, allow_null=True)
    correlation_id = serializers.CharField(
        max_length=64, required=False, allow_blank=True, default=""
    )


class MessageRouteSerializer(serializers.ModelSerializer):
    engagement_id = serializers.UUIDField(read_only=True)
    message_id = serializers.UUIDField(read_only=True)
    task_id = serializers.UUIDField(read_only=True)

    class Meta:
        model = MessageRoute
        fields = [
            "id",
            "engagement_id",
            "message_id",
            "recipient_type",
            "recipient",
            "status",
            "reason",
            "task_id",
            "created_at",
            "dispatched_at",
        ]
        read_only_fields = fields


class OrchestrationDecisionSerializer(serializers.ModelSerializer):
    engagement_id = serializers.UUIDField(read_only=True)
    task_id = serializers.UUIDField(read_only=True)

    class Meta:
        model = OrchestrationDecision
        fields = [
            "id",
            "engagement_id",
            "action",
            "idempotency_key",
            "source_event_id",
            "task_id",
            "rationale",
            "details",
            "created_at",
        ]
        read_only_fields = fields


class AgentRunSerializer(serializers.ModelSerializer):
    engagement_id = serializers.UUIDField(read_only=True)
    task_id = serializers.UUIDField(read_only=True)
    task_title = serializers.SerializerMethodField()
    estimated_cost_usd = serializers.DecimalField(
        max_digits=14, decimal_places=6, coerce_to_string=True, read_only=True
    )
    timeline = serializers.SerializerMethodField()
    can_cancel = serializers.SerializerMethodField()
    can_requeue = serializers.SerializerMethodField()
    stream_text = serializers.SerializerMethodField()

    def get_task_title(self, obj):
        return obj.task.title if obj.task_id and obj.task else None

    def get_stream_text(self, obj):
        if not self.context.get("include_stream", True):
            return None
        return obj.stream_text or ""

    def get_timeline(self, obj):
        if not self.context.get("include_timeline", False):
            return None
        return run_timeline(obj)

    def get_can_cancel(self, obj):
        return obj.status in {
            AgentRun.Status.CLAIMED,
            AgentRun.Status.RUNNING,
            AgentRun.Status.WAITING_FOR_INPUT,
            AgentRun.Status.WAITING_FOR_APPROVAL,
        }

    def get_can_requeue(self, obj):
        return bool(
            obj.task_id
            and obj.status
            in {
                AgentRun.Status.FAILED,
                AgentRun.Status.TIMED_OUT,
                AgentRun.Status.CANCELLED,
                AgentRun.Status.INTERRUPTED,
            }
            and obj.task
            and obj.task.status
            in {
                "FAILED",
                "CANCELLED",
            }
        )

    class Meta:
        model = AgentRun
        fields = [
            "id",
            "engagement_id",
            "task_id",
            "task_title",
            "agent_id",
            "agent_version",
            "agent_commit_hash",
            "agent_role",
            "provider",
            "model",
            "status",
            "attempt_number",
            "worker_id",
            "correlation_id",
            "metadata",
            "output",
            "usage",
            "prompt_tokens",
            "completion_tokens",
            "total_tokens",
            "estimated_cost_usd",
            "latency_ms",
            "metrics",
            "stream_text",
            "error_message",
            "lease_expires_at",
            "started_at",
            "finished_at",
            "created_at",
            "updated_at",
            "timeline",
            "can_cancel",
            "can_requeue",
        ]
        read_only_fields = fields


class AgentRunCancelSerializer(serializers.Serializer):
    rationale = serializers.CharField(
        max_length=2000, required=False, allow_blank=True, default=""
    )


class PlanStepSerializer(serializers.ModelSerializer):
    task_id = serializers.UUIDField(read_only=True)
    task_status = serializers.SerializerMethodField()
    depends_on_keys = serializers.ListField(child=serializers.CharField(), read_only=True)

    def get_task_status(self, obj):
        return obj.task.status if obj.task_id and obj.task else None

    class Meta:
        model = PlanStep
        fields = [
            "id",
            "key",
            "title",
            "description",
            "assigned_agent",
            "depends_on_keys",
            "requires_approval",
            "approval_reason",
            "task_id",
            "task_status",
            "status",
            "metadata",
            "position",
            "created_at",
            "updated_at",
        ]
        read_only_fields = fields


class EngagementPlanSerializer(serializers.ModelSerializer):
    engagement_id = serializers.UUIDField(read_only=True)
    created_by = serializers.SlugRelatedField(slug_field="username", read_only=True)
    steps = PlanStepSerializer(many=True, read_only=True)

    class Meta:
        model = EngagementPlan
        fields = [
            "id",
            "engagement_id",
            "objective",
            "status",
            "idempotency_key",
            "created_by",
            "metadata",
            "steps",
            "created_at",
            "updated_at",
        ]
        read_only_fields = fields


class PlanStepCreateSerializer(serializers.Serializer):
    key = serializers.CharField(max_length=80)
    title = serializers.CharField(max_length=200)
    description = serializers.CharField(required=False, allow_blank=True, default="")
    assigned_agent = serializers.CharField(max_length=120)
    depends_on = serializers.ListField(
        child=serializers.CharField(max_length=80), required=False, default=list
    )
    priority = serializers.CharField(required=False, allow_blank=True, default="MEDIUM")
    scope = serializers.CharField(required=False, allow_blank=True, default="")
    requires_approval = serializers.BooleanField(required=False, default=False)
    approval_reason = serializers.CharField(
        max_length=2000, required=False, allow_blank=True, default=""
    )
    metadata = serializers.DictField(required=False, default=dict)


class EngagementPlanCreateSerializer(serializers.Serializer):
    objective = serializers.CharField(max_length=4000)
    steps = PlanStepCreateSerializer(many=True)
    idempotency_key = serializers.CharField(
        max_length=200, required=False, allow_blank=True, allow_null=True, default=None
    )
    metadata = serializers.DictField(required=False, default=dict)


class ConflictSerializer(serializers.ModelSerializer):
    engagement_id = serializers.UUIDField(read_only=True)
    finding_id = serializers.UUIDField(read_only=True)
    source_message_id = serializers.UUIDField(read_only=True)
    escalation_approval_id = serializers.UUIDField(read_only=True)
    resolved_by = serializers.SlugRelatedField(slug_field="username", read_only=True)

    class Meta:
        model = Conflict
        fields = [
            "id",
            "engagement_id",
            "kind",
            "status",
            "dedupe_key",
            "summary",
            "details",
            "finding_id",
            "source_message_id",
            "escalation_approval_id",
            "resolution",
            "resolved_by",
            "resolved_at",
            "created_at",
            "updated_at",
        ]
        read_only_fields = fields


class ConflictResolveSerializer(serializers.Serializer):
    resolution = serializers.CharField(max_length=4000)
    status = serializers.ChoiceField(
        choices=["RESOLVED", "DISMISSED"], required=False, default="RESOLVED"
    )
    rationale = serializers.CharField(
        max_length=2000, required=False, allow_blank=True, default=""
    )


class BudgetUpdateSerializer(serializers.Serializer):
    token_budget = serializers.IntegerField(
        min_value=0, required=False, allow_null=True
    )
    cost_budget_usd = serializers.DecimalField(
        max_digits=14, decimal_places=6, min_value=0, required=False, allow_null=True
    )
    alert_threshold_percent = serializers.IntegerField(
        min_value=1, max_value=100, required=False, default=80
    )
    hard_stop = serializers.BooleanField(required=False, default=True)
    rationale = serializers.CharField(
        max_length=2000, required=False, allow_blank=True, default=""
    )


class BudgetAlertSerializer(serializers.ModelSerializer):
    engagement_id = serializers.UUIDField(read_only=True)
    budget_id = serializers.UUIDField(read_only=True)

    class Meta:
        model = BudgetAlert
        fields = [
            "id",
            "engagement_id",
            "budget_id",
            "kind",
            "message",
            "token_usage",
            "cost_usage_usd",
            "token_budget",
            "cost_budget_usd",
            "created_at",
        ]
        read_only_fields = fields
