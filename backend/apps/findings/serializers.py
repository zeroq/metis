from rest_framework import serializers

from .models import Finding, FindingChallenge, FindingTransition


class FindingTransitionSerializer(serializers.ModelSerializer):
    actor = serializers.CharField(source="actor_name", read_only=True)

    class Meta:
        model = FindingTransition
        fields = [
            "id",
            "from_status",
            "to_status",
            "actor",
            "rationale",
            "metadata",
            "created_at",
        ]
        read_only_fields = fields


class FindingChallengeSerializer(serializers.ModelSerializer):
    raised_by = serializers.CharField(source="raised_by_name", read_only=True)
    resolved_by = serializers.CharField(source="resolved_by_name", read_only=True)
    finding_id = serializers.UUIDField(read_only=True)

    class Meta:
        model = FindingChallenge
        fields = [
            "id",
            "finding_id",
            "kind",
            "message",
            "status",
            "raised_by",
            "raised_by_agent_run_id",
            "resolution",
            "resolved_by",
            "resolved_at",
            "created_at",
        ]
        read_only_fields = fields


class FindingSerializer(serializers.ModelSerializer):
    reported_by = serializers.CharField(source="reported_by_name", read_only=True)
    reviewed_by = serializers.SlugRelatedField(slug_field="username", read_only=True)
    target_id = serializers.UUIDField(read_only=True)
    endpoint_id = serializers.UUIDField(read_only=True)
    duplicate_of_id = serializers.UUIDField(read_only=True)
    task_ids = serializers.SerializerMethodField()
    evidence_ids = serializers.SerializerMethodField()
    duplicate_ids = serializers.SerializerMethodField()
    transitions = FindingTransitionSerializer(many=True, read_only=True)
    challenges = FindingChallengeSerializer(many=True, read_only=True)

    def get_task_ids(self, obj) -> list[str]:
        return sorted(str(task_id) for task_id in obj.tasks.values_list("id", flat=True))

    def get_evidence_ids(self, obj) -> list[str]:
        from apps.evidence.models import EvidenceArtifact

        return sorted(
            str(evidence_id)
            for evidence_id in EvidenceArtifact.objects.filter(
                engagement_id=obj.engagement_id, finding_id=obj.id
            ).values_list("id", flat=True)
        )

    def get_duplicate_ids(self, obj) -> list[str]:
        return sorted(
            str(finding_id)
            for finding_id in obj.duplicates.values_list("id", flat=True)
        )

    class Meta:
        model = Finding
        fields = [
            "id",
            "title",
            "description",
            "severity",
            "confidence",
            "status",
            "target_id",
            "endpoint_id",
            "reported_by",
            "reported_by_agent_run_id",
            "validation_rationale",
            "reviewed_by",
            "reviewed_at",
            "duplicate_of_id",
            "duplicate_ids",
            "task_ids",
            "evidence_ids",
            "metadata",
            "transitions",
            "challenges",
            "created_at",
            "updated_at",
        ]
        read_only_fields = fields


class FindingCreateSerializer(serializers.Serializer):
    title = serializers.CharField(max_length=200)
    description = serializers.CharField(
        required=False, allow_blank=True, default="", trim_whitespace=False
    )
    severity = serializers.ChoiceField(
        choices=Finding.Severity.choices, required=False
    )
    confidence = serializers.ChoiceField(
        choices=Finding.Confidence.choices, required=False
    )
    target_id = serializers.UUIDField(required=False, allow_null=True)
    endpoint_id = serializers.UUIDField(required=False, allow_null=True)
    task_ids = serializers.ListField(
        child=serializers.UUIDField(), required=False, allow_empty=True
    )
    duplicate_of_id = serializers.UUIDField(required=False, allow_null=True)
    reported_by_name = serializers.CharField(
        max_length=160, required=False, allow_blank=True, default=""
    )
    reported_by_agent_run_id = serializers.UUIDField(required=False, allow_null=True)
    validation_rationale = serializers.CharField(
        required=False, allow_blank=True, default="", trim_whitespace=False
    )
    metadata = serializers.JSONField(required=False)

    def validate_title(self, value):
        if not value.strip():
            raise serializers.ValidationError("Title is required.")
        return value.strip()


class FindingUpdateSerializer(serializers.Serializer):
    title = serializers.CharField(max_length=200, required=False)
    description = serializers.CharField(
        required=False, allow_blank=True, trim_whitespace=False
    )
    severity = serializers.ChoiceField(choices=Finding.Severity.choices, required=False)
    confidence = serializers.ChoiceField(
        choices=Finding.Confidence.choices, required=False
    )
    status = serializers.ChoiceField(choices=Finding.Status.choices, required=False)
    target_id = serializers.UUIDField(required=False, allow_null=True)
    endpoint_id = serializers.UUIDField(required=False, allow_null=True)
    duplicate_of_id = serializers.UUIDField(required=False, allow_null=True)
    task_ids = serializers.ListField(
        child=serializers.UUIDField(), required=False, allow_empty=True
    )
    validation_rationale = serializers.CharField(
        required=False, allow_blank=True, trim_whitespace=False
    )
    metadata = serializers.JSONField(required=False)
    rationale = serializers.CharField(
        required=False, allow_blank=True, default="", max_length=4000
    )

    def validate_title(self, value):
        if not value.strip():
            raise serializers.ValidationError("Title cannot be blank.")
        return value.strip()


class FindingTransitionInputSerializer(serializers.Serializer):
    status = serializers.ChoiceField(choices=Finding.Status.choices)
    rationale = serializers.CharField(
        required=False, allow_blank=True, default="", max_length=4000
    )
    duplicate_of_id = serializers.UUIDField(required=False, allow_null=True)


class FindingChallengeInputSerializer(serializers.Serializer):
    message = serializers.CharField(max_length=4000)
    kind = serializers.ChoiceField(
        choices=FindingChallenge.Kind.choices,
        required=False,
        default=FindingChallenge.Kind.CHALLENGE,
    )
    agent_name = serializers.CharField(
        max_length=160, required=False, allow_blank=True, default=""
    )
    agent_run_id = serializers.UUIDField(required=False, allow_null=True)


class FindingChallengeResolveSerializer(serializers.Serializer):
    resolution = serializers.CharField(max_length=4000)
    status = serializers.ChoiceField(
        choices=[
            FindingChallenge.Status.RESOLVED,
            FindingChallenge.Status.REJECTED,
        ],
        required=False,
        default=FindingChallenge.Status.RESOLVED,
    )
