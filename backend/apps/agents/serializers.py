from rest_framework import serializers

from .models import AgentMessage, OrchestrationDecision


class AgentMessageSerializer(serializers.ModelSerializer):
    engagement_id = serializers.UUIDField(read_only=True)
    task_id = serializers.UUIDField(read_only=True)
    agent_run_id = serializers.UUIDField(read_only=True)
    sender_actor = serializers.SlugRelatedField(slug_field="username", read_only=True)
    sender = serializers.CharField(source="sender_name", read_only=True)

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
            "message_type",
            "schema_version",
            "payload",
            "correlation_id",
            "created_at",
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
