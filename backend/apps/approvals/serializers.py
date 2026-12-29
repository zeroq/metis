from rest_framework import serializers

from .models import ApprovalDecision, ApprovalRequest


class ApprovalDecisionSerializer(serializers.ModelSerializer):
    actor = serializers.CharField(source="actor_name", read_only=True)
    decision = serializers.CharField(read_only=True)

    class Meta:
        model = ApprovalDecision
        fields = [
            "id",
            "decision",
            "actor",
            "rationale",
            "constraints",
            "created_at",
        ]
        read_only_fields = fields


class ApprovalRequestSerializer(serializers.ModelSerializer):
    requested_by = serializers.CharField(source="requested_by_name", read_only=True)
    task_id = serializers.UUIDField(read_only=True)
    agent_run_id = serializers.UUIDField(read_only=True)
    decision = serializers.SerializerMethodField()

    def get_decision(self, obj):
        if not hasattr(obj, "decision"):
            return None
        return ApprovalDecisionSerializer(obj.decision).data

    class Meta:
        model = ApprovalRequest
        fields = [
            "id",
            "status",
            "action_type",
            "tool_id",
            "tool_version",
            "targets",
            "action",
            "action_fingerprint",
            "rationale",
            "expected_impact",
            "constraints",
            "task_id",
            "agent_run_id",
            "requested_by",
            "provenance",
            "expires_at",
            "decided_at",
            "decision",
            "created_at",
            "updated_at",
        ]
        read_only_fields = fields


class ApprovalRequestCreateSerializer(serializers.Serializer):
    action_type = serializers.ChoiceField(
        choices=ApprovalRequest.ActionType.choices, required=False
    )
    tool_id = serializers.CharField(
        max_length=64, required=False, allow_blank=True, default=""
    )
    tool_version = serializers.CharField(
        max_length=32, required=False, allow_blank=True, default=""
    )
    targets = serializers.ListField(
        child=serializers.CharField(max_length=500), required=False, allow_empty=True
    )
    args = serializers.ListField(
        child=serializers.CharField(max_length=2000), required=False, allow_empty=True
    )
    mcp_tool_name = serializers.CharField(
        max_length=128, required=False, allow_blank=True, default=""
    )
    mcp_arguments = serializers.JSONField(required=False)
    scope_change = serializers.JSONField(required=False)
    candidate = serializers.CharField(
        max_length=500, required=False, allow_blank=True, default=""
    )
    report_id = serializers.CharField(
        max_length=64, required=False, allow_blank=True, default=""
    )
    artifact_id = serializers.CharField(
        max_length=64, required=False, allow_blank=True, default=""
    )
    artifact_sha256 = serializers.CharField(
        max_length=64, required=False, allow_blank=True, default=""
    )
    reason = serializers.CharField(
        max_length=500, required=False, allow_blank=True, default=""
    )
    proposed_action = serializers.JSONField(required=False)
    rationale = serializers.CharField()
    expected_impact = serializers.CharField(
        required=False, allow_blank=True, default="", trim_whitespace=False
    )
    constraints = serializers.JSONField(required=False)
    provenance = serializers.JSONField(required=False)
    requested_by_name = serializers.CharField(
        max_length=160, required=False, allow_blank=True, default=""
    )
    task_id = serializers.UUIDField(required=False, allow_null=True)
    agent_run_id = serializers.UUIDField(required=False, allow_null=True)
    expires_at = serializers.DateTimeField(required=False, allow_null=True)


class ApprovalDecisionInputSerializer(serializers.Serializer):
    decision = serializers.ChoiceField(choices=ApprovalDecision.Decision.choices)
    rationale = serializers.CharField(
        required=False, allow_blank=True, default="", max_length=4000
    )
    constraints = serializers.JSONField(required=False)
