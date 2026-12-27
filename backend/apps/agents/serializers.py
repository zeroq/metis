from apps.findings.models import Finding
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
    ProviderHealth,
    ProviderRoute,
    SecretAccessAudit,
    SecretCredential,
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
    is_read = serializers.SerializerMethodField()
    read_at = serializers.SerializerMethodField()
    task = serializers.SerializerMethodField()
    finding = serializers.SerializerMethodField()
    reply_count = serializers.SerializerMethodField()
    can_reply = serializers.SerializerMethodField()

    def _current_user(self):
        request = self.context.get("request")
        user = getattr(request, "user", None)
        return user if getattr(user, "is_authenticated", False) else None

    def _inbox_state(self, obj):
        user = self._current_user()
        if user is None:
            return None
        prefetched = getattr(obj, "_prefetched_objects_cache", {}).get("inbox_states")
        if prefetched is not None:
            for state in prefetched:
                if state.user_id == user.id:
                    return state
            return None
        return obj.inbox_states.filter(user=user).first()

    def get_is_read(self, obj):
        state = self._inbox_state(obj)
        return bool(state and state.read_at is not None)

    def get_read_at(self, obj):
        state = self._inbox_state(obj)
        if state and state.read_at:
            return state.read_at.isoformat()
        return None

    def get_task(self, obj):
        task = obj.task if obj.task_id else None
        if task is None:
            return None
        return {
            "id": str(task.id),
            "title": task.title,
            "status": task.status,
        }

    def get_finding(self, obj):
        if not obj.finding_id:
            return None
        cache = self.context.setdefault("_finding_cache", {})
        key = str(obj.finding_id)
        if key not in cache:
            finding = (
                Finding.objects.filter(
                    pk=obj.finding_id, engagement_id=obj.engagement_id
                )
                .only("id", "title", "status", "severity")
                .first()
            )
            cache[key] = (
                {
                    "id": str(finding.id),
                    "title": finding.title,
                    "status": finding.status,
                    "severity": finding.severity,
                }
                if finding
                else None
            )
        return cache[key]

    def get_reply_count(self, obj):
        prefetched = getattr(obj, "_prefetched_objects_cache", {}).get("replies")
        if prefetched is not None:
            return len(prefetched)
        return obj.replies.count()

    def get_can_reply(self, obj):
        from .services import ACTIONABLE_MESSAGE_TYPES

        return (
            obj.message_type in ACTIONABLE_MESSAGE_TYPES
            and obj.sender_type != AgentMessage.SenderType.HUMAN
        )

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
            "is_read",
            "read_at",
            "task",
            "finding",
            "reply_count",
            "can_reply",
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


class AgentMessageReplySerializer(serializers.Serializer):
    payload = serializers.DictField(default=dict)
    message_type = serializers.CharField(
        max_length=32, required=False, allow_blank=True, default=""
    )
    idempotency_key = serializers.CharField(
        max_length=64, required=False, allow_blank=True, default=""
    )
    rationale = serializers.CharField(
        max_length=4000, required=False, allow_blank=True, default=""
    )


class AgentMessageReadStateSerializer(serializers.Serializer):
    is_read = serializers.BooleanField()
    read_at = serializers.DateTimeField(allow_null=True)


class ProviderRouteSerializer(serializers.ModelSerializer):
    class Meta:
        model = ProviderRoute
        fields = [
            "id",
            "name",
            "agent_role",
            "capability_tier",
            "provider",
            "model",
            "priority",
            "enabled",
            "required_capabilities",
            "metadata",
            "created_at",
            "updated_at",
        ]
        read_only_fields = ["id", "created_at", "updated_at"]

    def validate_provider(self, value):
        from runtime.providers.base import ProviderRole
        from rest_framework.exceptions import ValidationError as DRFValidationError

        if value not in {member.value for member in ProviderRole}:
            raise DRFValidationError(
                f"Unsupported provider; choose one of {sorted(member.value for member in ProviderRole)}."
            )
        return value

    def validate_required_capabilities(self, value):
        from rest_framework.exceptions import ValidationError as DRFValidationError

        allowed = {
            "chat_completions",
            "streaming",
            "tool_calling",
            "structured_output",
            "function_calling",
            "sse_streaming",
        }
        if not isinstance(value, list) or any(item not in allowed for item in value):
            raise DRFValidationError(
                f"required_capabilities must be a list of {sorted(allowed)}."
            )
        return list(dict.fromkeys(value))


class ProviderHealthSerializer(serializers.ModelSerializer):
    class Meta:
        model = ProviderHealth
        fields = [
            "id",
            "provider",
            "model",
            "status",
            "consecutive_failures",
            "failure_count",
            "success_count",
            "last_error_code",
            "last_error_summary",
            "last_success_at",
            "last_failure_at",
            "last_checked_at",
            "cooldown_until",
            "metadata",
            "updated_at",
        ]
        read_only_fields = fields


class ProviderDefaultUpdateSerializer(serializers.Serializer):
    default_provider = serializers.CharField(
        max_length=80, required=False, allow_blank=True
    )
    default_model = serializers.CharField(
        max_length=160, required=False, allow_blank=True
    )
    rationale = serializers.CharField(
        max_length=2000, required=False, allow_blank=True, default=""
    )


class ModelPolicySerializer(serializers.Serializer):
    model_policy = serializers.JSONField(default=dict)
    rationale = serializers.CharField(
        max_length=2000, required=False, allow_blank=True, default=""
    )

    def validate_model_policy(self, value):
        from apps.engagements.validators import validate_model_policy

        return validate_model_policy(value)


class SecretCredentialSerializer(serializers.ModelSerializer):
    engagement_id = serializers.UUIDField(read_only=True)
    created_by = serializers.SlugRelatedField(slug_field="username", read_only=True)

    class Meta:
        model = SecretCredential
        fields = [
            "id",
            "engagement_id",
            "provider",
            "name",
            "backend",
            "secret_ref",
            "options",
            "status",
            "version",
            "last_validated_at",
            "last_rotated_at",
            "next_rotation_at",
            "rotation_interval_seconds",
            "last_error",
            "created_by",
            "created_at",
            "updated_at",
        ]
        read_only_fields = fields


class SecretCredentialCreateSerializer(serializers.Serializer):
    provider = serializers.CharField(max_length=80)
    name = serializers.CharField(max_length=160)
    backend = serializers.ChoiceField(choices=SecretCredential.Backend.choices)
    secret_ref = serializers.CharField(
        max_length=500, required=False, allow_blank=True, default=""
    )
    options = serializers.DictField(required=False, default=dict)
    rotation_interval_seconds = serializers.IntegerField(
        required=False, min_value=0, max_value=31_536_000, default=0
    )

    def validate_provider(self, value):
        from rest_framework.exceptions import ValidationError as DRFValidationError

        from runtime.providers.base import ProviderRole

        clean = value.strip()
        if clean not in {member.value for member in ProviderRole}:
            raise DRFValidationError(
                f"Unsupported provider; choose one of {sorted(member.value for member in ProviderRole)}."
            )
        return clean

    def validate_name(self, value):
        clean = value.strip()
        if not clean or len(clean) > 160:
            raise serializers.ValidationError("Secret name must be 1-160 characters.")
        return clean

    def validate_options(self, value):
        forbidden = {
            "value",
            "secret_value",
            "secret",
            "password",
            "token",
            "private_key",
            "api_key",
        }
        if any(str(key).lower() in forbidden for key in value):
            raise serializers.ValidationError(
                "Secret values must not be submitted or stored; provide only backend options."
            )
        return value

    def validate(self, attrs):
        backend = attrs.get("backend")
        secret_ref = (attrs.get("secret_ref") or "").strip()
        if backend != SecretCredential.Backend.ENV and not secret_ref:
            raise serializers.ValidationError(
                {"secret_ref": "A non-secret reference is required for this backend."}
            )
        if backend == SecretCredential.Backend.ENV:
            attrs["secret_ref"] = secret_ref or attrs.get("name", "")
        return attrs


class SecretCredentialUpdateSerializer(serializers.Serializer):
    secret_ref = serializers.CharField(
        max_length=500, required=False, allow_blank=True
    )
    options = serializers.DictField(required=False)
    rotation_interval_seconds = serializers.IntegerField(
        required=False, min_value=0, max_value=31_536_000
    )
    rationale = serializers.CharField(
        max_length=2000, required=False, allow_blank=True, default=""
    )

    def validate_options(self, value):
        return SecretCredentialCreateSerializer().validate_options(value)


class SecretCredentialRotateSerializer(serializers.Serializer):
    new_secret_ref = serializers.CharField(
        max_length=500, required=False, allow_blank=True, default=""
    )
    options = serializers.DictField(required=False, default=dict)
    rationale = serializers.CharField(
        max_length=2000, required=False, allow_blank=True, default=""
    )

    def validate_options(self, value):
        return SecretCredentialCreateSerializer().validate_options(value)


class SecretCredentialValidateSerializer(serializers.Serializer):
    rationale = serializers.CharField(
        max_length=2000, required=False, allow_blank=True, default=""
    )


class SecretAccessAuditSerializer(serializers.ModelSerializer):
    credential_id = serializers.UUIDField(read_only=True)
    engagement_id = serializers.UUIDField(read_only=True)
    actor = serializers.SlugRelatedField(slug_field="username", read_only=True)

    class Meta:
        model = SecretAccessAudit
        fields = [
            "id",
            "engagement_id",
            "credential_id",
            "provider",
            "secret_name",
            "backend",
            "action",
            "success",
            "error_code",
            "detail",
            "actor",
            "actor_name",
            "correlation_id",
            "created_at",
        ]
        read_only_fields = fields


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
    knowledge_used = serializers.SerializerMethodField()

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

    def get_knowledge_used(self, obj):
        """Versioned knowledge entries loaded into the run's advisory context."""
        raw = (obj.metadata or {}).get("knowledge")
        if not isinstance(raw, dict):
            return []
        entries = []
        for entry_id, provenance in sorted(raw.items()):
            if not isinstance(provenance, dict):
                continue
            entries.append(
                {
                    "id": str(entry_id),
                    "version": provenance.get("version", ""),
                    "commit_hash": provenance.get("commit_hash", ""),
                    "path": provenance.get("path", ""),
                    "title": provenance.get("title", ""),
                    "category": provenance.get("category", ""),
                }
            )
        return entries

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
            "knowledge_used",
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
