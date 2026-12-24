"""Report API serializers."""

from rest_framework import serializers

from .models import Report


class ReportSerializer(serializers.ModelSerializer):
    generated_by = serializers.CharField(source="generated_by_name", read_only=True)
    reviewed_by = serializers.CharField(source="reviewed_by_name", read_only=True)
    released_by = serializers.CharField(source="released_by_name", read_only=True)
    regenerated_from = serializers.UUIDField(source="regenerated_from_id", read_only=True)
    template_name = serializers.CharField(source="get_template_display", read_only=True)
    status_name = serializers.CharField(source="get_status_display", read_only=True)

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
            "source_hash",
            "metadata",
            "created_at",
            "updated_at",
        ]
        read_only_fields = fields


class ReportListSerializer(serializers.ModelSerializer):
    generated_by = serializers.CharField(source="generated_by_name", read_only=True)
    template_name = serializers.CharField(source="get_template_display", read_only=True)
    status_name = serializers.CharField(source="get_status_display", read_only=True)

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


class ReportCreateInput(serializers.Serializer):
    """Input for report generation POST."""

    title = serializers.CharField(
        max_length=300, required=False, allow_blank=True, default=""
    )
    template = serializers.ChoiceField(
        choices=Report.Template.choices, default=Report.Template.TECHNICAL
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
