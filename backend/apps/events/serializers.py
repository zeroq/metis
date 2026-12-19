from rest_framework import serializers

from .models import Event


class EventSerializer(serializers.ModelSerializer):
    actor = serializers.SlugRelatedField(slug_field="username", read_only=True)

    class Meta:
        model = Event
        fields = [
            "id",
            "event_type",
            "schema_version",
            "actor",
            "payload",
            "correlation_id",
            "task_id",
            "finding_id",
            "agent_run_id",
            "created_at",
        ]
        read_only_fields = fields

    def to_representation(self, instance):
        data = super().to_representation(instance)
        if not data.get("correlation_id"):
            data["correlation_id"] = None
        return data
