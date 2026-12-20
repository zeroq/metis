from apps.evidence.models import EvidenceArtifact
from apps.findings.models import Finding
from rest_framework import serializers

from .models import Endpoint, Target


class TargetSerializer(serializers.ModelSerializer):
    discovered_by = serializers.SlugRelatedField(slug_field="username", read_only=True)
    task_ids = serializers.SerializerMethodField()
    finding_ids = serializers.SerializerMethodField()
    evidence_ids = serializers.SerializerMethodField()
    endpoint_count = serializers.SerializerMethodField()

    def get_task_ids(self, obj) -> list[str]:
        return sorted(str(task_id) for task_id in obj.tasks.values_list("id", flat=True))

    def get_finding_ids(self, obj) -> list[str]:
        return sorted(
            str(finding_id)
            for finding_id in Finding.objects.filter(target=obj).values_list("id", flat=True)
        )

    def get_evidence_ids(self, obj) -> list[str]:
        return sorted(
            str(evidence_id)
            for evidence_id in EvidenceArtifact.objects.filter(
                engagement=obj.engagement, target_id=obj.id
            ).values_list("id", flat=True)
        )

    def get_endpoint_count(self, obj) -> int:
        return obj.endpoints.count()

    class Meta:
        model = Target
        fields = [
            "id",
            "kind",
            "identifier",
            "name",
            "description",
            "metadata",
            "discovery_source",
            "discovered_by",
            "confidence",
            "validation_status",
            "provenance",
            "source_task_id",
            "source_agent_run_id",
            "task_ids",
            "finding_ids",
            "evidence_ids",
            "endpoint_count",
            "first_seen_at",
            "last_seen_at",
            "created_at",
            "updated_at",
        ]
        read_only_fields = fields


class TargetDiscoverSerializer(serializers.Serializer):
    kind = serializers.ChoiceField(choices=Target.Kind.choices)
    identifier = serializers.CharField(max_length=500)
    name = serializers.CharField(max_length=200, required=False, allow_blank=True, default="")
    description = serializers.CharField(
        required=False, allow_blank=True, default="", trim_whitespace=False
    )
    metadata = serializers.JSONField(required=False)
    discovery_source = serializers.CharField(
        max_length=80, required=False, allow_blank=True, default=""
    )
    confidence = serializers.ChoiceField(
        choices=Target.Confidence.choices, required=False
    )
    validation_status = serializers.ChoiceField(
        choices=Target.ValidationStatus.choices, required=False
    )
    task_ids = serializers.ListField(
        child=serializers.UUIDField(), required=False, allow_empty=True
    )
    source_task_id = serializers.UUIDField(required=False, allow_null=True)
    source_agent_run_id = serializers.UUIDField(required=False, allow_null=True)


class TargetUpdateSerializer(serializers.Serializer):
    name = serializers.CharField(max_length=200, required=False, allow_blank=True)
    description = serializers.CharField(
        required=False, allow_blank=True, trim_whitespace=False
    )
    metadata = serializers.JSONField(required=False)
    discovery_source = serializers.CharField(
        max_length=80, required=False, allow_blank=True
    )
    confidence = serializers.ChoiceField(
        choices=Target.Confidence.choices, required=False
    )
    validation_status = serializers.ChoiceField(
        choices=Target.ValidationStatus.choices, required=False
    )
    task_ids = serializers.ListField(
        child=serializers.UUIDField(), required=False, allow_empty=True
    )


class EndpointSerializer(serializers.ModelSerializer):
    target_id = serializers.UUIDField(read_only=True)
    discovered_by = serializers.SlugRelatedField(slug_field="username", read_only=True)
    url = serializers.CharField(read_only=True)
    task_ids = serializers.SerializerMethodField()
    finding_ids = serializers.SerializerMethodField()
    evidence_ids = serializers.SerializerMethodField()

    def get_task_ids(self, obj) -> list[str]:
        return sorted(str(task_id) for task_id in obj.tasks.values_list("id", flat=True))

    def get_finding_ids(self, obj) -> list[str]:
        return sorted(
            str(finding_id)
            for finding_id in Finding.objects.filter(endpoint=obj).values_list("id", flat=True)
        )

    def get_evidence_ids(self, obj) -> list[str]:
        return sorted(
            str(evidence_id)
            for evidence_id in EvidenceArtifact.objects.filter(
                engagement=obj.engagement, endpoint_id=obj.id
            ).values_list("id", flat=True)
        )

    class Meta:
        model = Endpoint
        fields = [
            "id",
            "target_id",
            "method",
            "scheme",
            "host",
            "port",
            "path",
            "url",
            "auth_context",
            "parameters",
            "parameter_shape",
            "behavior",
            "request_ref",
            "response_ref",
            "technology_hints",
            "confidence",
            "validation_status",
            "normalized_key",
            "discovery_source",
            "discovered_by",
            "provenance",
            "metadata",
            "source_task_id",
            "source_agent_run_id",
            "task_ids",
            "finding_ids",
            "evidence_ids",
            "first_seen_at",
            "last_seen_at",
            "created_at",
            "updated_at",
        ]
        read_only_fields = fields


class EndpointDiscoverSerializer(serializers.Serializer):
    target_id = serializers.UUIDField()
    method = serializers.CharField(max_length=16, required=False, default="GET")
    scheme = serializers.CharField(max_length=16, required=False, allow_blank=True, default="")
    host = serializers.CharField(max_length=255, required=False, allow_blank=True, default="")
    port = serializers.IntegerField(
        required=False, allow_null=True, min_value=1, max_value=65535
    )
    path = serializers.CharField(
        max_length=2000, required=False, allow_blank=True, default="/"
    )
    auth_context = serializers.CharField(
        max_length=200, required=False, allow_blank=True, default=""
    )
    parameters = serializers.JSONField(required=False)
    behavior = serializers.CharField(max_length=200, required=False, allow_blank=True, default="")
    request_ref = serializers.CharField(max_length=500, required=False, allow_blank=True, default="")
    response_ref = serializers.CharField(max_length=500, required=False, allow_blank=True, default="")
    technology_hints = serializers.ListField(
        child=serializers.CharField(max_length=120), required=False, allow_empty=True
    )
    metadata = serializers.JSONField(required=False)
    discovery_source = serializers.CharField(
        max_length=80, required=False, allow_blank=True, default=""
    )
    confidence = serializers.ChoiceField(
        choices=Endpoint.Confidence.choices, required=False
    )
    validation_status = serializers.ChoiceField(
        choices=Endpoint.ValidationStatus.choices, required=False
    )
    task_ids = serializers.ListField(
        child=serializers.UUIDField(), required=False, allow_empty=True
    )
    source_task_id = serializers.UUIDField(required=False, allow_null=True)
    source_agent_run_id = serializers.UUIDField(required=False, allow_null=True)


class EndpointUpdateSerializer(serializers.Serializer):
    request_ref = serializers.CharField(max_length=500, required=False, allow_blank=True)
    response_ref = serializers.CharField(max_length=500, required=False, allow_blank=True)
    technology_hints = serializers.ListField(
        child=serializers.CharField(max_length=120), required=False, allow_empty=True
    )
    metadata = serializers.JSONField(required=False)
    parameters = serializers.JSONField(required=False)
    discovery_source = serializers.CharField(
        max_length=80, required=False, allow_blank=True
    )
    confidence = serializers.ChoiceField(
        choices=Endpoint.Confidence.choices, required=False
    )
    validation_status = serializers.ChoiceField(
        choices=Endpoint.ValidationStatus.choices, required=False
    )
    task_ids = serializers.ListField(
        child=serializers.UUIDField(), required=False, allow_empty=True
    )
