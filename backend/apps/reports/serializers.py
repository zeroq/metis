"""Report API serializers."""

from rest_framework import serializers

from .models import Report


class ReportSerializer(serializers.ModelSerializer):
    generated_by = serializers.CharField(source="generated_by_name", read_only=True)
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
            "status",
            "status_name",
            "generated_by",
            "git_commit_hash",
            "git_path",
            "manifest_path",
            "sha256",
            "manifest_sha256",
            "finding_count",
            "evidence_count",
            "source_hash",
            "metadata",
            "created_at",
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
            "status",
            "status_name",
            "generated_by",
            "finding_count",
            "evidence_count",
            "source_hash",
            "sha256",
            "manifest_sha256",
            "git_commit_hash",
            "git_path",
            "manifest_path",
            "created_at",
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
