"""Knowledge proposal and catalog API serializers."""

from rest_framework import serializers

from .models import KnowledgeProposal


class KnowledgeProposalSerializer(serializers.ModelSerializer):
    submitted_by = serializers.CharField(source="submitted_by_name", read_only=True)
    reviewed_by = serializers.CharField(source="reviewed_by_name", read_only=True)
    owner = serializers.CharField(source="owner_name", read_only=True)
    assigned_reviewer = serializers.CharField(
        source="assigned_reviewer_name", read_only=True
    )
    assigned_by = serializers.CharField(source="assigned_by_name", read_only=True)
    retired_by = serializers.CharField(source="retired_by_name", read_only=True)
    category_name = serializers.CharField(source="get_category_display", read_only=True)
    status_name = serializers.CharField(source="get_status_display", read_only=True)
    supersedes = serializers.UUIDField(source="supersedes_id", read_only=True)
    superseded_by = serializers.UUIDField(source="superseded_by_id", read_only=True)

    class Meta:
        model = KnowledgeProposal
        fields = [
            "id",
            "engagement",
            "entry_id",
            "version",
            "title",
            "category",
            "category_name",
            "summary",
            "content",
            "tags",
            "safety_notes",
            "provenance",
            "status",
            "status_name",
            "submitted_by",
            "submitted_at",
            "reviewed_by",
            "reviewed_at",
            "review_rationale",
            "owner",
            "assigned_reviewer",
            "assigned_at",
            "assigned_by",
            "supersedes",
            "superseded_by",
            "retired_at",
            "retired_by",
            "retirement_rationale",
            "last_revalidated_at",
            "review_due_at",
            "revalidation_interval_days",
            "git_commit_hash",
            "git_path",
            "published_at",
            "metadata",
            "created_at",
            "updated_at",
        ]
        read_only_fields = fields


class KnowledgeProposalInput(serializers.Serializer):
    entry_id = serializers.RegexField(
        r"^[a-z0-9][a-z0-9-]{1,99}$",
        error_messages={
            "invalid": "Use a lowercase slug (letters, digits, hyphens) of 2-100 characters."
        },
    )
    version = serializers.RegexField(
        r"^\d+\.\d+\.\d+$",
        error_messages={"invalid": "Version must use semantic versioning, e.g. 1.0.0."},
    )
    title = serializers.CharField(max_length=200)
    category = serializers.ChoiceField(choices=KnowledgeProposal.Category.choices)
    summary = serializers.CharField(max_length=2000)
    content = serializers.CharField()
    tags = serializers.ListField(
        child=serializers.CharField(max_length=64), required=False, default=list
    )
    safety_notes = serializers.ListField(
        child=serializers.CharField(max_length=500), required=False, default=list
    )
    source = serializers.CharField(
        max_length=500, required=False, allow_blank=True, default=""
    )
    finding_ids = serializers.ListField(
        child=serializers.UUIDField(), required=False, default=list
    )
    revalidation_interval_days = serializers.IntegerField(
        required=False, min_value=0, max_value=3650, default=0
    )
    submit = serializers.BooleanField(required=False, default=True)

    def validate_tags(self, value):
        return list(dict.fromkeys(tag.strip() for tag in value if tag.strip()))

    def validate_safety_notes(self, value):
        return [note.strip() for note in value if note.strip()]

    def validate_content(self, value):
        if not value.strip():
            raise serializers.ValidationError("Content cannot be blank.")
        return value


class KnowledgeReviewInput(serializers.Serializer):
    decision = serializers.ChoiceField(
        choices=["APPROVE", "REJECT", "REQUEST_CHANGES"]
    )
    rationale = serializers.CharField(required=False, allow_blank=True, default="")


class KnowledgeAssignInput(serializers.Serializer):
    assigned_reviewer = serializers.CharField(
        required=False, allow_blank=True, max_length=150
    )
    owner = serializers.CharField(required=False, allow_blank=True, max_length=150)
    rationale = serializers.CharField(
        required=False, allow_blank=True, default="", max_length=2000
    )


class KnowledgeRetireInput(serializers.Serializer):
    rationale = serializers.CharField(allow_blank=False, max_length=2000)


class KnowledgeRevalidateInput(serializers.Serializer):
    rationale = serializers.CharField(
        required=False, allow_blank=True, default="", max_length=2000
    )
    revalidation_interval_days = serializers.IntegerField(
        required=False, min_value=0, max_value=3650
    )


class KnowledgeRevalidationDueInput(serializers.Serializer):
    rationale = serializers.CharField(required=False, allow_blank=True, default="", max_length=2000)


class KnowledgeReviewerSerializer(serializers.Serializer):
    username = serializers.CharField()
    role = serializers.CharField()
