from rest_framework import serializers

from . import services
from .models import Engagement, EngagementAuditEvent, ScopeRule
from .validators import (
    validate_autonomy_policy,
    validate_completion_policy,
    validate_evidence_policy,
    validate_execution_policy,
    validate_model_policy,
    validate_scope_pattern,
)


class EngagementSerializer(serializers.ModelSerializer):
    created_by = serializers.SlugRelatedField(slug_field="username", read_only=True)
    execution_policy = serializers.JSONField(required=False)
    autonomy_policy = serializers.JSONField(required=False)
    model_policy = serializers.JSONField(required=False)
    evidence_policy = serializers.JSONField(required=False)
    completion_policy = serializers.JSONField(required=False)
    execution_stopped_by = serializers.SlugRelatedField(
        slug_field="username", read_only=True
    )

    class Meta:
        model = Engagement
        fields = [
            "id",
            "slug",
            "name",
            "description",
            "status",
            "allowed_tools",
            "execution_policy",
            "execution_stopped_at",
            "execution_stop_reason",
            "execution_stopped_by",
            "autonomy_policy",
            "model_policy",
            "evidence_policy",
            "completion_policy",
            "git_commit_hash",
            "created_by",
            "created_at",
            "updated_at",
        ]
        read_only_fields = [
            "id",
            "git_commit_hash",
            "created_by",
            "created_at",
            "updated_at",
            "execution_stopped_at",
            "execution_stop_reason",
            "execution_stopped_by",
        ]

    def validate_slug(self, value):
        if self.instance is not None and value != self.instance.slug:
            raise serializers.ValidationError(
                "The engagement slug cannot be changed after creation."
            )
        return value

    def validate_allowed_tools(self, value):
        if not isinstance(value, list) or any(
            not isinstance(item, str) or not item.strip() for item in value
        ):
            raise serializers.ValidationError("Must be a list of non-empty tool IDs.")
        return list(dict.fromkeys(item.strip() for item in value))

    def validate_execution_policy(self, value):
        return validate_execution_policy(value)

    def validate_autonomy_policy(self, value):
        return validate_autonomy_policy(value)


    def validate_model_policy(self, value):
        return validate_model_policy(value)

    def validate_evidence_policy(self, value):
        return validate_evidence_policy(value)

    def validate_completion_policy(self, value):
        return validate_completion_policy(value)

    def create(self, validated_data):
        actor = self.context["request"].user
        return services.create_engagement(actor=actor, data=validated_data)

    def update(self, instance, validated_data):
        actor = self.context["request"].user
        return services.update_engagement(
            engagement=instance, actor=actor, changes=validated_data
        )


class ScopeRuleSerializer(serializers.ModelSerializer):
    added_by = serializers.SlugRelatedField(slug_field="username", read_only=True)

    class Meta:
        model = ScopeRule
        fields = [
            "id",
            "rule_type",
            "target_kind",
            "pattern",
            "notes",
            "added_by",
            "created_at",
        ]
        read_only_fields = ["id", "added_by", "created_at"]

    def validate(self, attrs):
        instance = self.instance
        target_kind = attrs.get(
            "target_kind", instance.target_kind if instance is not None else None
        )
        pattern = attrs.get(
            "pattern", instance.pattern if instance is not None else None
        )
        if target_kind is None or pattern is None:
            raise serializers.ValidationError(
                {"pattern": "target_kind and pattern are required."}
            )
        attrs["pattern"] = validate_scope_pattern(target_kind, pattern)
        return attrs

    def create(self, validated_data):
        return services.add_scope_rule(
            engagement=self.context["engagement"],
            actor=self.context["request"].user,
            data=validated_data,
        )

    def update(self, instance, validated_data):
        return services.update_scope_rule(
            rule=instance,
            actor=self.context["request"].user,
            changes=validated_data,
        )


class AuditEventSerializer(serializers.ModelSerializer):
    actor = serializers.SlugRelatedField(slug_field="username", read_only=True)

    class Meta:
        model = EngagementAuditEvent
        fields = [
            "id",
            "actor",
            "action",
            "target_type",
            "target_id",
            "summary",
            "details",
            "rationale",
            "correlation_id",
            "created_at",
        ]
        read_only_fields = fields
