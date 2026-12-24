import uuid

from django.conf import settings
from django.db import models


class Report(models.Model):
    class Template(models.TextChoices):
        TECHNICAL = "TECHNICAL", "Technical"
        EXECUTIVE = "EXECUTIVE", "Executive"

    class Status(models.TextChoices):
        GENERATED = "GENERATED", "Generated"
        IN_REVIEW = "IN_REVIEW", "In review"
        CHANGES_REQUESTED = "CHANGES_REQUESTED", "Changes requested"
        APPROVED = "APPROVED", "Approved"
        REJECTED = "REJECTED", "Rejected"
        RELEASED = "RELEASED", "Released"
        SUPERSEDED = "SUPERSEDED", "Superseded"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    engagement = models.ForeignKey(
        "engagements.Engagement",
        on_delete=models.CASCADE,
        related_name="reports",
    )
    title = models.CharField(max_length=300, blank=True)
    template = models.CharField(
        max_length=16, choices=Template.choices, default=Template.TECHNICAL, db_index=True
    )
    template_version = models.CharField(max_length=32, blank=True, default="")
    template_commit_hash = models.CharField(max_length=40, blank=True, default="")
    template_path = models.CharField(max_length=500, blank=True, default="")
    template_sha256 = models.CharField(max_length=64, blank=True, default="")
    status = models.CharField(
        max_length=24, choices=Status.choices, default=Status.GENERATED, db_index=True
    )
    generated_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="generated_reports",
    )
    generated_by_name = models.CharField(max_length=160, blank=True, default="")
    reviewed_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="reviewed_reports",
    )
    reviewed_by_name = models.CharField(max_length=160, blank=True, default="")
    reviewed_at = models.DateTimeField(null=True, blank=True)
    review_rationale = models.TextField(blank=True, default="")
    released_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="released_reports",
    )
    released_by_name = models.CharField(max_length=160, blank=True, default="")
    released_at = models.DateTimeField(null=True, blank=True)
    release_rationale = models.TextField(blank=True, default="")
    regenerated_from = models.ForeignKey(
        "self",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="regenerations",
    )
    git_commit_hash = models.CharField(max_length=40, blank=True)
    git_path = models.CharField(max_length=500, blank=True)
    manifest_path = models.CharField(max_length=500, blank=True)
    html_path = models.CharField(max_length=500, blank=True, default="")
    html_sha256 = models.CharField(max_length=64, blank=True, default="")
    pdf_path = models.CharField(max_length=500, blank=True, default="")
    pdf_sha256 = models.CharField(max_length=64, blank=True, default="")
    sha256 = models.CharField(max_length=64, blank=True, db_index=True)
    manifest_sha256 = models.CharField(max_length=64, blank=True, db_index=True)
    finding_count = models.IntegerField(default=0)
    evidence_count = models.IntegerField(default=0)
    source_hash = models.CharField(max_length=64, blank=True, db_index=True)
    metadata = models.JSONField(default=dict, blank=True)
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-created_at"]
        indexes = [
            models.Index(
                fields=["engagement", "created_at"], name="report_eng_created_idx"
            ),
            models.Index(
                fields=["engagement", "status"], name="report_eng_status_idx"
            ),
            models.Index(
                fields=["engagement", "template"], name="report_eng_template_idx"
            ),
        ]

    def __str__(self) -> str:
        return f"Report {self.id} ({self.engagement.slug}) – {self.title or 'Untitled'}"
