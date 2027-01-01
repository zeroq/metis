from rest_framework import serializers

from .models import TrafficExchange, TrafficFindingBinding


class TrafficFindingBindingSerializer(serializers.ModelSerializer):
    exchange = serializers.UUIDField(source="exchange_id", read_only=True)
    finding = serializers.UUIDField(source="finding_id", read_only=True)
    finding_title = serializers.CharField(source="finding.title", read_only=True)
    bound_by = serializers.SlugRelatedField(slug_field="username", read_only=True)

    class Meta:
        model = TrafficFindingBinding
        fields = [
            "id",
            "exchange",
            "finding",
            "finding_title",
            "role",
            "note",
            "bound_by",
            "bound_by_name",
            "created_at",
            "updated_at",
        ]
        read_only_fields = fields


class TrafficExchangeSerializer(serializers.ModelSerializer):
    engagement = serializers.UUIDField(source="engagement_id", read_only=True)
    request_evidence = serializers.UUIDField(source="request_evidence_id", read_only=True)
    response_evidence = serializers.UUIDField(
        source="response_evidence_id", read_only=True
    )
    request_evidence_purged = serializers.SerializerMethodField()
    response_evidence_purged = serializers.SerializerMethodField()
    response_incomplete = serializers.SerializerMethodField()
    response_incomplete_reason = serializers.SerializerMethodField()
    response_bytes_received = serializers.SerializerMethodField()
    response_expected_length = serializers.SerializerMethodField()
    response_read_error = serializers.SerializerMethodField()
    tool_invocation = serializers.UUIDField(
        source="tool_invocation_id", read_only=True
    )
    target = serializers.UUIDField(source="target_id", read_only=True)
    endpoint = serializers.UUIDField(source="endpoint_id", read_only=True)
    bindings = TrafficFindingBindingSerializer(many=True, read_only=True)

    class Meta:
        model = TrafficExchange
        fields = [
            "id",
            "engagement",
            "source",
            "method",
            "url",
            "scheme",
            "host",
            "port",
            "path",
            "query",
            "status_code",
            "reason_phrase",
            "request_headers",
            "response_headers",
            "request_media_type",
            "response_media_type",
            "request_size",
            "response_size",
            "duration_ms",
            "request_evidence",
            "response_evidence",
            "request_evidence_purged",
            "response_evidence_purged",
            "response_incomplete",
            "response_incomplete_reason",
            "response_bytes_received",
            "response_expected_length",
            "response_read_error",
            "tool_invocation",
            "tool_id",
            "tool_version",
            "agent_run_id",
            "task_id",
            "target",
            "endpoint",
            "correlation_id",
            "metadata",
            "capture_error",
            "bindings",
            "captured_at",
        ]
        read_only_fields = fields

    def _purged(self, artifact) -> bool:
        return bool(artifact is not None and artifact.purged_at is not None)

    def get_request_evidence_purged(self, obj) -> bool:
        return self._purged(obj.request_evidence)

    def get_response_evidence_purged(self, obj) -> bool:
        return self._purged(obj.response_evidence)

    @staticmethod
    def _metadata(obj) -> dict:
        return obj.metadata if isinstance(obj.metadata, dict) else {}

    @staticmethod
    def _response_provenance(obj) -> dict:
        artifact = obj.response_evidence if obj.response_evidence_id else None
        provenance = getattr(artifact, "provenance", None)
        return provenance if isinstance(provenance, dict) else {}

    def get_response_incomplete(self, obj) -> bool:
        metadata = self._metadata(obj)
        provenance = self._response_provenance(obj)
        return bool(
            metadata.get("response_incomplete")
            or metadata.get("response_body_incomplete")
            or metadata.get("response_body_truncated")
            or provenance.get("body_incomplete")
            or provenance.get("body_truncated")
        )

    def get_response_incomplete_reason(self, obj) -> str:
        metadata = self._metadata(obj)
        provenance = self._response_provenance(obj)
        reason = (
            metadata.get("response_incomplete_reason")
            or provenance.get("incomplete_reason")
            or ""
        )
        if not reason and self.get_response_incomplete(obj):
            reason = "size_limit"
        return str(reason)

    def get_response_bytes_received(self, obj):
        metadata = self._metadata(obj)
        provenance = self._response_provenance(obj)
        value = metadata.get("response_bytes_received")
        if value is None:
            value = provenance.get("bytes_received")
        return value

    def get_response_expected_length(self, obj):
        metadata = self._metadata(obj)
        provenance = self._response_provenance(obj)
        value = metadata.get("response_expected_length")
        if value is None:
            value = provenance.get("expected_length")
        return value

    def get_response_read_error(self, obj) -> str:
        metadata = self._metadata(obj)
        provenance = self._response_provenance(obj)
        return str(
            metadata.get("response_read_error")
            or provenance.get("read_error")
            or ""
        )


class TrafficBindSerializer(serializers.Serializer):
    finding_id = serializers.UUIDField()
    role = serializers.ChoiceField(
        choices=TrafficFindingBinding.Role.choices,
        default=TrafficFindingBinding.Role.SUPPORTING,
    )
    note = serializers.CharField(required=False, allow_blank=True, default="", max_length=4000)


class TrafficUnbindSerializer(serializers.Serializer):
    finding_id = serializers.UUIDField()
