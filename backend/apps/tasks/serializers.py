from django.contrib.auth import get_user_model
from rest_framework import serializers

from .models import Task

User = get_user_model()


class TaskSerializer(serializers.ModelSerializer):
    owner = serializers.SlugRelatedField(slug_field="username", read_only=True)
    created_by = serializers.SlugRelatedField(slug_field="username", read_only=True)
    depends_on = serializers.SerializerMethodField()

    def get_depends_on(self, obj) -> list[str]:
        return [str(dependency.id) for dependency in obj.depends_on.all()]

    class Meta:
        model = Task
        fields = [
            "id",
            "title",
            "description",
            "status",
            "priority",
            "owner",
            "assigned_agent",
            "provider",
            "model",
            "scope",
            "metadata",
            "depends_on",
            "timeout_seconds",
            "max_retries",
            "attempt_count",
            "claimed_by",
            "claimed_at",
            "lease_expires_at",
            "created_by",
            "created_at",
            "updated_at",
        ]
        read_only_fields = fields


class TaskCreateSerializer(serializers.Serializer):
    title = serializers.CharField(max_length=200)
    description = serializers.CharField(
        required=False, allow_blank=True, default="", trim_whitespace=False
    )
    priority = serializers.ChoiceField(
        choices=Task.Priority.choices, required=False, default=Task.Priority.MEDIUM
    )
    owner = serializers.SlugRelatedField(
        slug_field="username",
        queryset=User.objects.filter(is_active=True),
        required=False,
        allow_null=True,
    )
    assigned_agent = serializers.CharField(
        max_length=120, required=False, allow_blank=True, default=""
    )
    provider = serializers.ChoiceField(
        choices=["openai_compatible", "openrouter"],
        required=False,
        allow_blank=True,
        default="",
    )
    model = serializers.CharField(
        max_length=160, required=False, allow_blank=True, default=""
    )
    scope = serializers.CharField(
        required=False, allow_blank=True, default="", trim_whitespace=False
    )
    timeout_seconds = serializers.IntegerField(
        required=False, min_value=1, max_value=3600, default=300
    )
    max_retries = serializers.IntegerField(
        required=False, min_value=0, max_value=10, default=2
    )
    depends_on = serializers.PrimaryKeyRelatedField(
        queryset=Task.objects.all(), many=True, required=False
    )

    def validate_title(self, value):
        if not value.strip():
            raise serializers.ValidationError("Title is required.")
        return value.strip()


class TaskUpdateSerializer(serializers.Serializer):
    title = serializers.CharField(max_length=200, required=False)
    description = serializers.CharField(
        required=False, allow_blank=True, trim_whitespace=False
    )
    status = serializers.ChoiceField(choices=Task.Status.choices, required=False)
    priority = serializers.ChoiceField(choices=Task.Priority.choices, required=False)
    owner = serializers.SlugRelatedField(
        slug_field="username",
        queryset=User.objects.filter(is_active=True),
        required=False,
        allow_null=True,
    )
    assigned_agent = serializers.CharField(
        max_length=120, required=False, allow_blank=True
    )
    provider = serializers.ChoiceField(
        choices=["openai_compatible", "openrouter"],
        required=False,
        allow_blank=True,
    )
    model = serializers.CharField(
        max_length=160, required=False, allow_blank=True
    )
    scope = serializers.CharField(
        required=False, allow_blank=True, trim_whitespace=False
    )
    timeout_seconds = serializers.IntegerField(
        required=False, min_value=1, max_value=3600
    )
    max_retries = serializers.IntegerField(
        required=False, min_value=0, max_value=10
    )
    depends_on = serializers.PrimaryKeyRelatedField(
        queryset=Task.objects.all(), many=True, required=False
    )
    rationale = serializers.CharField(
        required=False, allow_blank=True, max_length=2000, default=""
    )

    def validate_title(self, value):
        if not value.strip():
            raise serializers.ValidationError("Title cannot be blank.")
        return value.strip()


class TaskDetailSerializer(TaskSerializer):
    """Read serializer retained as an alias for clarity in views."""


__all__ = [
    "TaskCreateSerializer",
    "TaskDetailSerializer",
    "TaskSerializer",
    "TaskUpdateSerializer",
]
