"""Report API serializers."""

from rest_framework import serializers

from .models import Report


def _report_excluded_evidence(obj) -> list[dict]:
    metadata = obj.metadata if isinstance(obj.metadata, dict) else {}
    return list(metadata.get("excluded_unsafe_evidence") or [])


def _report_excluded_count(obj) -> int:
    metadata = obj.metadata if isinstance(obj.metadata, dict) else {}
    value = metadata.get("excluded_evidence_count")
    if isinstance(value, int):
        return value
    return len(_report_excluded_evidence(obj))


class ReportSerializer(serializers.ModelSerializer):
    generated_by = serializers.CharField(source="generated_by_name", read_only=True)
    reviewed_by = serializers.CharField(source="reviewed_by_name", read_only=True)
    released_by = serializers.CharField(source="released_by_name", read_only=True)
    regenerated_from = serializers.UUIDField(source="regenerated_from_id", read_only=True)
    template_name = serializers.CharField(source="get_template_display", read_only=True)
    status_name = serializers.CharField(source="get_status_display", read_only=True)
    excluded_evidence_count = serializers.SerializerMethodField()
    excluded_evidence = serializers.SerializerMethodField()

    class Meta:
        model = Report
        fields = [
            "id",
            "engagement",
            "title",
            "template",
            "template_name",
            "template_version",
            "template_commit_hash",
            "template_path",
            "template_sha256",
            "status",
            "status_name",
            "generated_by",
            "reviewed_by",
            "reviewed_at",
            "review_rationale",
            "released_by",
            "released_at",
            "release_rationale",
            "regenerated_from",
            "git_commit_hash",
            "git_path",
            "manifest_path",
            "html_path",
            "html_sha256",
            "pdf_path",
            "pdf_sha256",
            "sha256",
            "manifest_sha256",
            "finding_count",
            "evidence_count",
            "excluded_evidence_count",
            "excluded_evidence",
            "source_hash",
            "metadata",
            "created_at",
            "updated_at",
        ]
        read_only_fields = fields

    def get_excluded_evidence_count(self, obj) -> int:
        return _report_excluded_count(obj)

    def get_excluded_evidence(self, obj) -> list[dict]:
        return _report_excluded_evidence(obj)


class ReportListSerializer(serializers.ModelSerializer):
    generated_by = serializers.CharField(source="generated_by_name", read_only=True)
    template_name = serializers.CharField(source="get_template_display", read_only=True)
    status_name = serializers.CharField(source="get_status_display", read_only=True)
    excluded_evidence_count = serializers.SerializerMethodField()
    excluded_evidence = serializers.SerializerMethodField()

    class Meta:
        model = Report
        fields = [
            "id",
            "title",
            "template",
            "template_name",
            "template_version",
            "template_commit_hash",
            "status",
            "status_name",
            "generated_by",
            "reviewed_by",
            "released_by",
            "finding_count",
            "evidence_count",
            "excluded_evidence_count",
            "excluded_evidence",
            "source_hash",
            "sha256",
            "manifest_sha256",
            "html_sha256",
            "pdf_sha256",
            "git_commit_hash",
            "git_path",
            "manifest_path",
            "html_path",
            "pdf_path",
            "created_at",
            "updated_at",
        ]
        read_only_fields = fields

    def get_excluded_evidence_count(self, obj) -> int:
        return _report_excluded_count(obj)

    def get_excluded_evidence(self, obj) -> list[dict]:
        return _report_excluded_evidence(obj)


class ReportCreateInput(serializers.Serializer):
    """Input for report generation POST."""

    title = serializers.CharField(
        max_length=300, required=False, allow_blank=True, default=""
    )
    template = serializers.ChoiceField(
        choices=Report.Template.choices, default=Report.Template.TECHNICAL
    )


class ReportEvidencePrepareInput(serializers.Serializer):
    """Optional filter selecting which report-linked artifacts to prepare."""

    artifact_ids = serializers.ListField(
        child=serializers.UUIDField(), required=False, allow_empty=True
    )


class ReportRationaleInput(serializers.Serializer):
    rationale = serializers.CharField(
        required=False, allow_blank=True, default="", max_length=4000
    )


class ReportReviewInput(serializers.Serializer):
    decision = serializers.ChoiceField(
        choices=["APPROVE", "REQUEST_CHANGES", "REJECT"]
    )
    rationale = serializers.CharField(
        required=False, allow_blank=True, default="", max_length=4000
    )
