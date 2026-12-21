"""Knowledge proposal API serializers."""

from rest_framework import serializers

from .models import KnowledgeProposal


class KnowledgeProposalSerializer(serializers.ModelSerializer):
    submitted_by = serializers.CharField(source="submitted_by_name", read_only=True)
    reviewed_by = serializers.CharField(source="reviewed_by_name", read_only=True)
    category_name = serializers.CharField(source="get_category_display", read_only=True)
    status_name = serializers.CharField(source="get_status_display", read_only=True)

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
            "git_commit_hash",
            "git_path",
            "published_at",
            "metadata",
            "created_at",
            "updated_at",
        ]
        read_only_fields = fields


class KnowledgeProposalCreateSerializer(serializers.Serializer):
    """Serializer for creating a new knowledge proposal (DRAFT -> PENDING_REVIEW)."""

    category = serializers.ChoiceField(
        choices=KnowledgeProposal.Status.choices,
        required=True,
    )
    slug = serializers.SlugField(max_length=80, required=True)
    title = serializers.CharField(max_length=200, required=True)
    summary = serializers.CharField(required=True, allow_blank=False, trim_whitespace=False)
    content = serializers.CharField(required=True, allow_blank=False, trim_whitespace=False)
    tags = serializers.ListField(
        child=serializers.CharField(max_length=50),
        default=list,
        required=False,
        allow_empty=True,
    )
    safety_notes = serializers.ListField(
        child=serializers.CharField(max_length=500),
        default=list,
        required=False,
        allow_empty=True,
    )
    source_finding_ids = serializers.ListField(
        child=serializers.UUIDField(),
        default=list,
        required=False,
        allow_empty=True,
    )
    version = serializers.CharField(max_length=20, default="0.1.0")

    def validate(self, data):
        # Validate slug pattern (no path traversal, safe characters only)
        slug = data.get("slug") or ""
        if slug != slug.strip():
            raise serializers.ValidationError({"slug": "Slug must not have leading/trailing whitespace."})
        if "/" in slug or "\\" in slug:
            raise serializers.ValidationError({"slug": "Slug must not contain '/' or '\\' characters."})

        # Validate version is semver-like (basic check)
        version = data.get("version", "")
        if version and not all(part.isdigit() for part in version.split(".") if part):
            raise serializers.ValidationError({"version": f"Version '{version}' is not valid semver."})

        return data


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
