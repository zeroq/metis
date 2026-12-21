"""Knowledge proposal and review workflow records.

Published knowledge entries themselves are versioned YAML files in Git; this
model stores the review workflow state, attribution, and Git provenance.
"""

import uuid

from django.conf import settings
from django.db import models
from django.utils import timezone


class KnowledgeProposal(models.Model):
    class Status(models.TextChoices):
        DRAFT = "DRAFT", "Draft"
        PENDING_REVIEW = "PENDING_REVIEW", "Pending review"
        REJECTED = "REJECTED", "Rejected"
        PUBLISHED = "PUBLISHED", "Published"

    class Category(models.TextChoices):
        VULNERABILITY_PATTERN = "vulnerability-pattern", "Vulnerability pattern"
        TESTING_METHODOLOGY = "testing-methodology", "Testing methodology"
        TECHNOLOGY = "technology", "Technology"
        PAYLOAD_KNOWLEDGE = "payload-knowledge", "Payload knowledge"
        LESSON_LEARNED = "lesson-learned", "Lesson learned"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    engagement = models.ForeignKey(
        "engagements.Engagement",
        on_delete=models.CASCADE,
        related_name="knowledge_proposals",
    )
    entry_id = models.CharField(max_length=100, db_index=True)
    version = models.CharField(max_length=32)
    title = models.CharField(max_length=200)
    category = models.CharField(max_length=40, choices=Category.choices, db_index=True)
    summary = models.TextField()
    content = models.TextField()
    tags = models.JSONField(default=list, blank=True)
    safety_notes = models.JSONField(default=list, blank=True)
    provenance = models.JSONField(default=dict, blank=True)
    status = models.CharField(
        max_length=20,
        choices=Status.choices,
        default=Status.DRAFT,
        db_index=True,
    )
    submitted_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="submitted_knowledge_proposals",
    )
    submitted_by_name = models.CharField(max_length=160, blank=True, default="")
    submitted_at = models.DateTimeField(default=timezone.now, db_index=True)
    reviewed_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="reviewed_knowledge_proposals",
    )
    reviewed_by_name = models.CharField(max_length=160, blank=True, default="")
    reviewed_at = models.DateTimeField(null=True, blank=True)
    review_rationale = models.TextField(blank=True, default="")
    git_commit_hash = models.CharField(max_length=40, blank=True)
    git_path = models.CharField(max_length=500, blank=True)
    published_at = models.DateTimeField(null=True, blank=True)
    metadata = models.JSONField(default=dict, blank=True)
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-created_at"]
        indexes = [
            models.Index(
                fields=["engagement", "status"], name="know_prop_eng_status_idx"
            ),
            models.Index(fields=["status"], name="know_prop_status_idx"),
            models.Index(
                fields=["entry_id", "version"], name="know_prop_entry_version_idx"
            ),
        ]

    def __str__(self) -> str:
        return f"{self.title} ({self.status}, {self.category})"
