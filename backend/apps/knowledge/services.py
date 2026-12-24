"""Versioned knowledge proposal validation, review, lifecycle, and Git publishing."""

from __future__ import annotations

import difflib
import json
import re
import uuid
from datetime import timedelta

import yaml
from apps.accounts.permissions import (
    accessible_engagements,
    can_propose_knowledge,
    can_review_knowledge,
    get_engagement_capabilities,
)
from apps.engagements.audit import record_audit_event
from apps.engagements.models import Engagement, EngagementAuditEvent
from apps.events.services import record_event
from apps.findings.models import Finding
from apps.gitstore.catalog import CatalogRegistry
from apps.gitstore.service import GitStoreService
from django.contrib.auth import get_user_model
from django.db import models, transaction
from django.utils import timezone
from jsonschema import Draft202012Validator
from jsonschema import ValidationError as JsonSchemaValidationError
from rest_framework.exceptions import PermissionDenied, ValidationError

from .models import KnowledgeProposal

CATEGORY_DIRECTORIES = {
    KnowledgeProposal.Category.VULNERABILITY_PATTERN: "vulnerability-pattern",
    KnowledgeProposal.Category.TESTING_METHODOLOGY: "testing-methodology",
    KnowledgeProposal.Category.TECHNOLOGY: "technology",
    KnowledgeProposal.Category.PAYLOAD_KNOWLEDGE: "payload-knowledge",
    KnowledgeProposal.Category.LESSON_LEARNED: "lesson-learned",
}

CATALOG_LIFECYCLES = (
    "active",
    "published",
    "revalidation_due",
    "superseded",
    "retired",
    "all",
)

ACTIVE_PROPOSAL_STATUSES = (
    KnowledgeProposal.Status.PUBLISHED,
    KnowledgeProposal.Status.REVALIDATION_DUE,
)

HISTORICAL_PROPOSAL_STATUSES = (
    KnowledgeProposal.Status.PUBLISHED,
    KnowledgeProposal.Status.SUPERSEDED,
    KnowledgeProposal.Status.RETIRED,
    KnowledgeProposal.Status.REVALIDATION_DUE,
)

DEFAULT_REVALIDATION_INTERVAL_DAYS = {
    KnowledgeProposal.Category.LESSON_LEARNED: 180,
    KnowledgeProposal.Category.VULNERABILITY_PATTERN: 365,
    KnowledgeProposal.Category.TESTING_METHODOLOGY: 365,
    KnowledgeProposal.Category.TECHNOLOGY: 365,
    KnowledgeProposal.Category.PAYLOAD_KNOWLEDGE: 365,
}

_SEMVER_RE = re.compile(r"^(\d+)\.(\d+)\.(\d+)$")
_UNSET = object()


def _version_tuple(version: str) -> tuple[int, int, int]:
    match = _SEMVER_RE.fullmatch(version or "")
    if not match:
        raise ValidationError({"version": "Version must use semantic versioning."})
    return tuple(int(part) for part in match.groups())


def _knowledge_validator(git_service: GitStoreService) -> Draft202012Validator:
    schema = git_service.read_text("schemas/knowledge.schema.json")
    return Draft202012Validator(json.loads(schema))


def _provenance_source(proposal_input: dict) -> str:
    return (proposal_input.get("source") or "").strip()


def _normalise_finding_ids(values) -> list[str]:
    result = []
    for value in values or []:
        try:
            identifier = str(uuid.UUID(str(value)))
        except (ValueError, TypeError, AttributeError) as exc:
            raise ValidationError({"finding_ids": "Finding IDs must be valid UUIDs."}) from exc
        if identifier not in result:
            result.append(identifier)
    return result


def _default_revalidation_interval(category: str) -> int:
    return DEFAULT_REVALIDATION_INTERVAL_DAYS.get(
        category, DEFAULT_REVALIDATION_INTERVAL_DAYS[KnowledgeProposal.Category.TECHNOLOGY]
    )


def validate_lesson_source(engagement, category: str, finding_ids: list[str]) -> None:
    """Enforce evidence-grounded lessons from COMPLETED engagements."""
    if category == KnowledgeProposal.Category.LESSON_LEARNED:
        if engagement.status != Engagement.Status.COMPLETED:
            raise ValidationError(
                {
                    "category": "Lessons learned may only be curated from a COMPLETED engagement."
                }
            )
        if not finding_ids:
            raise ValidationError(
                {
                    "finding_ids": "Lessons learned require at least one confirmed finding from the completed engagement."
                }
            )
    if finding_ids:
        findings = {
            str(finding.id): finding
            for finding in Finding.objects.filter(
                engagement=engagement, id__in=finding_ids
            )
        }
        if len(findings) != len(finding_ids):
            raise ValidationError(
                {
                    "finding_ids": "Every linked finding must belong to this engagement."
                }
            )
        if category == KnowledgeProposal.Category.LESSON_LEARNED:
            unconfirmed = [
                str(finding.id)
                for finding in findings.values()
                if finding.status != Finding.Status.CONFIRMED
            ]
            if unconfirmed:
                raise ValidationError(
                    {
                        "finding_ids": "Lesson learned findings must be CONFIRMED: "
                        + ", ".join(sorted(unconfirmed))
                    }
                )


def build_entry_payload(
    *,
    proposal_input: dict,
    engagement,
    curated_by: str,
    curated_at,
    existing_provenance: dict | None = None,
) -> dict:
    finding_ids = _normalise_finding_ids(
        proposal_input.get("finding_ids")
        if "finding_ids" in proposal_input
        else (existing_provenance or {}).get("finding_ids", [])
    )
    source = _provenance_source(proposal_input) or (
        (existing_provenance or {}).get("source") or f"engagement:{engagement.slug}"
    )
    payload = {
        "id": proposal_input["entry_id"],
        "version": proposal_input["version"],
        "title": proposal_input["title"].strip(),
        "category": proposal_input["category"],
        "summary": proposal_input["summary"].strip(),
        "content": proposal_input["content"],
        "tags": proposal_input.get("tags", []),
        "safety_notes": proposal_input.get("safety_notes", []),
        "provenance": {
            "source": source,
            "engagement_slug": engagement.slug,
            "finding_ids": finding_ids,
            "curated_by": curated_by,
            "curated_at": curated_at.isoformat(),
        },
    }
    return payload


def _validate_payload_schema(git_service: GitStoreService, payload: dict) -> None:
    try:
        _knowledge_validator(git_service).validate(payload)
    except JsonSchemaValidationError as exc:
        raise ValidationError(
            {"knowledge": f"Knowledge entry schema validation failed: {exc.message}"}
        ) from exc


def _check_duplicate(engagement, entry_id: str, version: str, *, exclude_id=None) -> None:
    qs = KnowledgeProposal.objects.filter(
        entry_id=entry_id,
        version=version,
        status__in=(
            KnowledgeProposal.Status.PENDING_REVIEW,
            KnowledgeProposal.Status.PUBLISHED,
            KnowledgeProposal.Status.SUPERSEDED,
            KnowledgeProposal.Status.RETIRED,
            KnowledgeProposal.Status.REVALIDATION_DUE,
        ),
    )
    if exclude_id is not None:
        qs = qs.exclude(pk=exclude_id)
    if qs.exists():
        raise ValidationError(
            {"entry_id": f"A proposal for '{entry_id}' version {version} already exists."}
        )


def _actor_name(actor) -> str:
    if actor is not None and getattr(actor, "is_authenticated", False):
        return actor.get_username()
    return "system"


def _actor_email(actor, actor_name: str) -> str:
    if actor_name == "system":
        return "system@metis.local"
    return getattr(actor, "email", "") or f"{actor_name}@metis.local"


def _audit(
    *,
    proposal,
    actor,
    action,
    summary,
    details,
    rationale,
    correlation_id,
):
    record_audit_event(
        engagement=proposal.engagement,
        actor=actor,
        action=action,
        target_type="knowledge_proposal",
        target_id=str(proposal.id),
        summary=summary,
        details=details,
        rationale=rationale,
        correlation_id=correlation_id,
    )


def _latest_published_proposal(entry_id: str, *, exclude_id=None):
    qs = KnowledgeProposal.objects.filter(
        entry_id=entry_id, status__in=ACTIVE_PROPOSAL_STATUSES
    )
    if exclude_id is not None:
        qs = qs.exclude(pk=exclude_id)
    return qs.order_by("-published_at", "-created_at").first()


def create_proposal(
    *,
    engagement,
    actor,
    proposal_input: dict,
    submit: bool = True,
    git_service: GitStoreService | None = None,
) -> KnowledgeProposal:
    if not can_propose_knowledge(actor, engagement):
        raise PermissionDenied(
            "You do not have permission to propose knowledge for this engagement."
        )
    input_data = dict(proposal_input)
    if "source" not in input_data:
        input_data["source"] = ""
    if "finding_ids" not in input_data:
        input_data["finding_ids"] = []
    input_data.setdefault("revalidation_interval_days", 0)
    _check_duplicate(engagement, input_data["entry_id"], input_data["version"])
    validate_lesson_source(
        engagement, input_data["category"], input_data["finding_ids"]
    )
    git_service = git_service or GitStoreService()
    now = timezone.now()
    payload = build_entry_payload(
        proposal_input=input_data,
        engagement=engagement,
        curated_by=_actor_name(actor),
        curated_at=now,
    )
    _validate_payload_schema(git_service, payload)

    status = (
        KnowledgeProposal.Status.PENDING_REVIEW
        if submit
        else KnowledgeProposal.Status.DRAFT
    )
    prior = _latest_published_proposal(input_data["entry_id"])
    correlation_id = str(uuid.uuid4())
    actor_name = _actor_name(actor)
    with transaction.atomic():
        proposal = KnowledgeProposal.objects.create(
            engagement=engagement,
            entry_id=input_data["entry_id"],
            version=input_data["version"],
            title=input_data["title"].strip(),
            category=input_data["category"],
            summary=input_data["summary"].strip(),
            content=input_data["content"],
            tags=input_data["tags"],
            safety_notes=input_data["safety_notes"],
            provenance={
                "source": payload["provenance"]["source"],
                "finding_ids": payload["provenance"]["finding_ids"],
            },
            status=status,
            submitted_by=actor if getattr(actor, "is_authenticated", False) else None,
            submitted_by_name=actor_name,
            submitted_at=now,
            owner=actor if getattr(actor, "is_authenticated", False) else None,
            owner_name=actor_name,
            supersedes=prior,
            revalidation_interval_days=input_data.get("revalidation_interval_days", 0),
            metadata={"schema_validated": True},
        )
        if submit:
            _audit(
                proposal=proposal,
                actor=actor,
                action=EngagementAuditEvent.Action.KNOWLEDGE_SUBMITTED,
                summary=f"Knowledge proposal submitted: {proposal.title} ({proposal.entry_id} v{proposal.version})",
                details={
                    "proposal_id": str(proposal.id),
                    "entry_id": proposal.entry_id,
                    "version": proposal.version,
                    "category": proposal.category,
                    "owner": proposal.owner_name,
                    "supersedes": str(prior.id) if prior else None,
                },
                rationale="Knowledge proposal submitted for review.",
                correlation_id=correlation_id,
            )
            record_event(
                engagement=engagement,
                event_type="knowledge.submitted",
                actor=actor,
                payload={
                    "proposal_id": str(proposal.id),
                    "entry_id": proposal.entry_id,
                    "version": proposal.version,
                    "category": proposal.category,
                    "summary": f"Knowledge proposal {proposal.entry_id} submitted for review.",
                },
                correlation_id=correlation_id,
            )
    return proposal


def update_draft_proposal(
    *,
    proposal: KnowledgeProposal,
    actor,
    proposal_input: dict,
    git_service: GitStoreService | None = None,
) -> KnowledgeProposal:
    engagement = proposal.engagement
    if not can_propose_knowledge(actor, engagement):
        raise PermissionDenied(
            "You do not have permission to edit knowledge proposals for this engagement."
        )
    if proposal.status != KnowledgeProposal.Status.DRAFT:
        raise ValidationError({"status": "Only draft proposals may be edited."})

    merged = {
        "entry_id": proposal_input.get("entry_id", proposal.entry_id),
        "version": proposal_input.get("version", proposal.version),
        "title": proposal_input.get("title", proposal.title),
        "category": proposal_input.get("category", proposal.category),
        "summary": proposal_input.get("summary", proposal.summary),
        "content": proposal_input.get("content", proposal.content),
        "tags": proposal_input.get("tags", proposal.tags),
        "safety_notes": proposal_input.get("safety_notes", proposal.safety_notes),
        "source": proposal_input.get("source", proposal.provenance.get("source", "")),
        "finding_ids": proposal_input.get(
            "finding_ids", proposal.provenance.get("finding_ids", [])
        ),
    }
    _check_duplicate(
        engagement, merged["entry_id"], merged["version"], exclude_id=proposal.id
    )
    validate_lesson_source(engagement, merged["category"], merged["finding_ids"])
    git_service = git_service or GitStoreService()
    payload = build_entry_payload(
        proposal_input=merged,
        engagement=engagement,
        curated_by=_actor_name(actor),
        curated_at=timezone.now(),
    )
    _validate_payload_schema(git_service, payload)
    with transaction.atomic():
        locked = KnowledgeProposal.objects.select_for_update().get(pk=proposal.pk)
        if locked.status != KnowledgeProposal.Status.DRAFT:
            raise ValidationError({"status": "Only draft proposals may be edited."})
        locked.entry_id = payload["id"]
        for field in (
            "version",
            "title",
            "category",
            "summary",
            "content",
            "tags",
            "safety_notes",
        ):
            setattr(locked, field, payload[field])
        if "revalidation_interval_days" in proposal_input:
            locked.revalidation_interval_days = proposal_input[
                "revalidation_interval_days"
            ]
        locked.provenance = {
            "source": payload["provenance"]["source"],
            "finding_ids": payload["provenance"]["finding_ids"],
        }
        locked.save()
    return locked


def submit_proposal(*, proposal: KnowledgeProposal, actor) -> KnowledgeProposal:
    engagement = proposal.engagement
    if not can_propose_knowledge(actor, engagement):
        raise PermissionDenied(
            "You do not have permission to submit knowledge proposals for this engagement."
        )
    if proposal.status != KnowledgeProposal.Status.DRAFT:
        raise ValidationError({"status": "Only draft proposals may be submitted."})
    _check_duplicate(
        engagement, proposal.entry_id, proposal.version, exclude_id=proposal.id
    )
    validate_lesson_source(
        engagement, proposal.category, proposal.provenance.get("finding_ids", [])
    )
    correlation_id = str(uuid.uuid4())
    now = timezone.now()
    with transaction.atomic():
        locked = KnowledgeProposal.objects.select_for_update().get(pk=proposal.pk)
        if locked.status != KnowledgeProposal.Status.DRAFT:
            raise ValidationError({"status": "Only draft proposals may be submitted."})
        locked.status = KnowledgeProposal.Status.PENDING_REVIEW
        locked.submitted_by = actor if getattr(actor, "is_authenticated", False) else None
        locked.submitted_by_name = _actor_name(actor)
        locked.submitted_at = now
        locked.save(
            update_fields=[
                "status",
                "submitted_by",
                "submitted_by_name",
                "submitted_at",
                "updated_at",
            ]
        )
        _audit(
            proposal=locked,
            actor=actor,
            action=EngagementAuditEvent.Action.KNOWLEDGE_SUBMITTED,
            summary=f"Knowledge proposal submitted: {locked.title} ({locked.entry_id} v{locked.version})",
            details={
                "proposal_id": str(locked.id),
                "entry_id": locked.entry_id,
                "version": locked.version,
                "category": locked.category,
            },
            rationale="Knowledge proposal resubmitted for review.",
            correlation_id=correlation_id,
        )
        record_event(
            engagement=engagement,
            event_type="knowledge.submitted",
            actor=actor,
            payload={
                "proposal_id": str(locked.id),
                "entry_id": locked.entry_id,
                "version": locked.version,
                "category": locked.category,
                "summary": f"Knowledge proposal {locked.entry_id} submitted for review.",
            },
            correlation_id=correlation_id,
        )
    return locked


def review_proposal(
    *,
    proposal: KnowledgeProposal,
    actor,
    decision: str,
    rationale: str = "",
    git_service: GitStoreService | None = None,
) -> KnowledgeProposal:
    engagement = proposal.engagement
    if not can_review_knowledge(actor, engagement):
        raise PermissionDenied(
            "You do not have permission to review knowledge proposals for this engagement."
        )
    if proposal.status != KnowledgeProposal.Status.PENDING_REVIEW:
        raise ValidationError({"status": "Only pending proposals may be reviewed."})
    if decision not in ("APPROVE", "REJECT", "REQUEST_CHANGES"):
        raise ValidationError({"decision": "Unsupported review decision."})
    rationale = (rationale or "").strip()
    if decision != "APPROVE" and not rationale:
        raise ValidationError(
            {"rationale": "A rationale is required for rejection or requested changes."}
        )

    reviewer_name = _actor_name(actor)
    now = timezone.now()
    correlation_id = str(uuid.uuid4())
    if decision == "APPROVE":
        finding_ids = proposal.provenance.get("finding_ids", [])
        validate_lesson_source(engagement, proposal.category, finding_ids)
        git_service = git_service or GitStoreService()
        catalog = CatalogRegistry(git_service)
        catalog_entries_map = catalog.load_knowledge()
        expected_path = (
            f"knowledge-base/{CATEGORY_DIRECTORIES[proposal.category]}/{proposal.entry_id}.yaml"
        )
        existing = catalog_entries_map.get(proposal.entry_id)
        if existing is not None:
            if existing.data.get("category") != proposal.category:
                raise ValidationError(
                    {
                        "category": "Published entries cannot change category for the same entry id."
                    }
                )
            if _version_tuple(proposal.version) <= _version_tuple(existing.version):
                raise ValidationError(
                    {
                        "version": "A new knowledge version must be greater than the published version."
                    }
                )
            target_path = existing.relative_path
        else:
            target_path = expected_path

        payload = build_entry_payload(
            proposal_input={
                "entry_id": proposal.entry_id,
                "version": proposal.version,
                "title": proposal.title,
                "category": proposal.category,
                "summary": proposal.summary,
                "content": proposal.content,
                "tags": proposal.tags,
                "safety_notes": proposal.safety_notes,
                "source": proposal.provenance.get("source", ""),
                "finding_ids": finding_ids,
            },
            engagement=engagement,
            curated_by=reviewer_name,
            curated_at=now,
        )
        _validate_payload_schema(git_service, payload)
        yaml_text = yaml.safe_dump(
            payload, sort_keys=False, allow_unicode=True, default_flow_style=False
        )
        commit = git_service.write_and_commit(
            relative_path=target_path,
            content=yaml_text,
            commit_message=(
                f"Publish knowledge entry {proposal.entry_id} v{proposal.version} "
                f"from engagement {engagement.slug}"
            ),
            author_name=reviewer_name,
            author_email=_actor_email(actor, reviewer_name),
        )
        with transaction.atomic():
            locked = KnowledgeProposal.objects.select_for_update().get(pk=proposal.pk)
            if locked.status != KnowledgeProposal.Status.PENDING_REVIEW:
                raise ValidationError(
                    {"status": "Proposal was already reviewed by another actor."}
                )
            prior_versions = list(
                KnowledgeProposal.objects.select_for_update()
                .filter(entry_id=locked.entry_id, status__in=ACTIVE_PROPOSAL_STATUSES)
                .exclude(pk=locked.pk)
                .order_by("-published_at", "-created_at")
            )
            latest_prior = prior_versions[0] if prior_versions else None
            for prior in prior_versions:
                prior.status = KnowledgeProposal.Status.SUPERSEDED
                prior.superseded_by = locked
                prior.save(
                    update_fields=["status", "superseded_by", "updated_at"]
                )
                _audit(
                    proposal=prior,
                    actor=actor,
                    action=EngagementAuditEvent.Action.KNOWLEDGE_SUPERSEDED,
                    summary=(
                        f"Knowledge entry superseded: {prior.entry_id} "
                        f"v{prior.version} -> v{locked.version}"
                    ),
                    details={
                        "proposal_id": str(prior.id),
                        "entry_id": prior.entry_id,
                        "version": prior.version,
                        "superseded_by_proposal_id": str(locked.id),
                        "superseded_by_version": locked.version,
                        "git_commit_hash": commit.commit_hash,
                    },
                    rationale=rationale or "Superseded by a newer published version.",
                    correlation_id=correlation_id,
                )
                record_event(
                    engagement=prior.engagement,
                    event_type="knowledge.superseded",
                    actor=actor,
                    payload={
                        "proposal_id": str(prior.id),
                        "entry_id": prior.entry_id,
                        "version": prior.version,
                        "superseded_by_proposal_id": str(locked.id),
                        "superseded_by_version": locked.version,
                        "git_commit_hash": commit.commit_hash,
                        "summary": (
                            f"Knowledge entry {prior.entry_id} v{prior.version} superseded by "
                            f"v{locked.version}."
                        ),
                    },
                    correlation_id=correlation_id,
                )

            interval_days = locked.revalidation_interval_days or _default_revalidation_interval(
                locked.category
            )
            review_due_at = now + timedelta(days=interval_days)
            locked.status = KnowledgeProposal.Status.PUBLISHED
            locked.provenance = payload["provenance"]
            locked.reviewed_by = (
                actor if getattr(actor, "is_authenticated", False) else None
            )
            locked.reviewed_by_name = reviewer_name
            locked.reviewed_at = now
            locked.review_rationale = rationale
            locked.supersedes = latest_prior
            locked.git_commit_hash = commit.commit_hash
            locked.git_path = commit.relative_path
            locked.published_at = now
            locked.last_revalidated_at = now
            locked.review_due_at = review_due_at
            locked.revalidation_interval_days = interval_days
            locked.metadata = {
                **(locked.metadata or {}),
                "schema_validated": True,
                "published_commit_hash": commit.commit_hash,
                "published_path": commit.relative_path,
                "supersedes": str(latest_prior.id) if latest_prior else None,
                "revalidation_interval_days": interval_days,
                "review_due_at": review_due_at.isoformat(),
            }
            locked.save()
            _audit(
                proposal=locked,
                actor=actor,
                action=EngagementAuditEvent.Action.KNOWLEDGE_REVIEWED,
                summary=f"Knowledge proposal approved: {locked.title}",
                details={
                    "proposal_id": str(locked.id),
                    "entry_id": locked.entry_id,
                    "version": locked.version,
                    "decision": "APPROVE",
                    "git_commit_hash": commit.commit_hash,
                    "supersedes": str(latest_prior.id) if latest_prior else None,
                },
                rationale=rationale,
                correlation_id=correlation_id,
            )
            _audit(
                proposal=locked,
                actor=actor,
                action=EngagementAuditEvent.Action.KNOWLEDGE_PUBLISHED,
                summary=f"Knowledge entry published: {locked.entry_id} v{locked.version}",
                details={
                    "proposal_id": str(locked.id),
                    "entry_id": locked.entry_id,
                    "version": locked.version,
                    "git_commit_hash": commit.commit_hash,
                    "git_path": commit.relative_path,
                    "last_revalidated_at": locked.last_revalidated_at.isoformat(),
                    "review_due_at": review_due_at.isoformat(),
                    "revalidation_interval_days": interval_days,
                    "supersedes": str(latest_prior.id) if latest_prior else None,
                },
                rationale=rationale or "Approved knowledge entry published to Git.",
                correlation_id=correlation_id,
            )
            record_event(
                engagement=engagement,
                event_type="knowledge.reviewed",
                actor=actor,
                payload={
                    "proposal_id": str(locked.id),
                    "entry_id": locked.entry_id,
                    "version": locked.version,
                    "decision": "APPROVE",
                    "git_commit_hash": commit.commit_hash,
                    "summary": f"Knowledge proposal {locked.entry_id} approved.",
                },
                correlation_id=correlation_id,
            )
            record_event(
                engagement=engagement,
                event_type="knowledge.published",
                actor=actor,
                payload={
                    "proposal_id": str(locked.id),
                    "entry_id": locked.entry_id,
                    "version": locked.version,
                    "git_commit_hash": commit.commit_hash,
                    "git_path": commit.relative_path,
                    "review_due_at": review_due_at.isoformat(),
                    "summary": f"Knowledge entry {locked.entry_id} v{locked.version} published.",
                },
                correlation_id=correlation_id,
            )
        return locked

    new_status = (
        KnowledgeProposal.Status.REJECTED
        if decision == "REJECT"
        else KnowledgeProposal.Status.DRAFT
    )
    with transaction.atomic():
        locked = KnowledgeProposal.objects.select_for_update().get(pk=proposal.pk)
        if locked.status != KnowledgeProposal.Status.PENDING_REVIEW:
            raise ValidationError(
                {"status": "Proposal was already reviewed by another actor."}
            )
        locked.status = new_status
        locked.reviewed_by = actor if getattr(actor, "is_authenticated", False) else None
        locked.reviewed_by_name = reviewer_name
        locked.reviewed_at = now
        locked.review_rationale = rationale
        locked.save(
            update_fields=[
                "status",
                "reviewed_by",
                "reviewed_by_name",
                "reviewed_at",
                "review_rationale",
                "updated_at",
            ]
        )
        _audit(
            proposal=locked,
            actor=actor,
            action=EngagementAuditEvent.Action.KNOWLEDGE_REVIEWED,
            summary=f"Knowledge proposal {decision.lower().replace('_', ' ')}: {locked.title}",
            details={
                "proposal_id": str(locked.id),
                "entry_id": locked.entry_id,
                "version": locked.version,
                "decision": decision,
            },
            rationale=rationale,
            correlation_id=correlation_id,
        )
        record_event(
            engagement=engagement,
            event_type="knowledge.reviewed",
            actor=actor,
            payload={
                "proposal_id": str(locked.id),
                "entry_id": locked.entry_id,
                "version": locked.version,
                "decision": decision,
                "summary": f"Knowledge proposal {locked.entry_id} reviewed: {decision}.",
            },
            correlation_id=correlation_id,
        )
    return locked


# ---------------------------------------------------------------------------
# Review diff, ownership, lifecycle actions, and catalog search/filter
# ---------------------------------------------------------------------------

_DIFF_FIELDS = ("title", "category", "summary", "content", "tags", "safety_notes")


def _proposal_snapshot(proposal: KnowledgeProposal) -> dict:
    return {
        "id": str(proposal.id),
        "entry_id": proposal.entry_id,
        "version": proposal.version,
        "title": proposal.title,
        "category": proposal.category,
        "summary": proposal.summary,
        "content": proposal.content,
        "tags": list(proposal.tags or []),
        "safety_notes": list(proposal.safety_notes or []),
        "provenance": dict(proposal.provenance or {}),
        "status": proposal.status,
        "git_commit_hash": proposal.git_commit_hash,
        "git_path": proposal.git_path,
        "published_at": proposal.published_at.isoformat() if proposal.published_at else None,
    }


def _published_entry_snapshot(git_service: GitStoreService, entry_id: str) -> dict | None:
    try:
        entries = CatalogRegistry(git_service).load_knowledge()
    except Exception as exc:  # GitStoreError/CatalogValidationError sanitized
        raise ValidationError(
            {"catalog": "Knowledge catalog is unavailable for comparison."}
        ) from exc
    artifact = entries.get(entry_id)
    if artifact is None:
        return None
    data = artifact.data
    return {
        "id": artifact.artifact_id,
        "version": artifact.version,
        "title": data.get("title", ""),
        "category": data.get("category", ""),
        "summary": data.get("summary", ""),
        "content": data.get("content", ""),
        "tags": list(data.get("tags", []) or []),
        "safety_notes": list(data.get("safety_notes", []) or []),
        "provenance": dict(data.get("provenance", {}) or {}),
        "path": artifact.relative_path,
        "commit_hash": artifact.git_commit_hash,
    }


def proposal_diff(
    proposal: KnowledgeProposal, git_service: GitStoreService | None = None
) -> dict:
    """Compare a proposal against the currently published Git version and history."""
    git_service = git_service or GitStoreService()
    published = _published_entry_snapshot(git_service, proposal.entry_id)
    proposed = _proposal_snapshot(proposal)
    changes: dict[str, dict] = {}
    for field in _DIFF_FIELDS:
        before = published.get(field) if published else None
        after = proposed.get(field)
        changes[field] = {
            "before": before,
            "after": after,
            "changed": (before != after) if published else True,
        }
    content_diff: list[str] = []
    if published is not None:
        content_diff = list(
            difflib.unified_diff(
                str(published.get("content") or "").splitlines(),
                str(proposed.get("content") or "").splitlines(),
                fromfile=f"{proposal.entry_id}@{published['version']}",
                tofile=f"{proposal.entry_id}@{proposed['version']} (proposed)",
                lineterm="",
            )
        )
    prior_versions = [
        _proposal_snapshot(prior)
        for prior in KnowledgeProposal.objects.filter(
            entry_id=proposal.entry_id, engagement=proposal.engagement
        )
        .exclude(pk=proposal.pk)
        .filter(
            status__in=(
                KnowledgeProposal.Status.PUBLISHED,
                KnowledgeProposal.Status.SUPERSEDED,
                KnowledgeProposal.Status.RETIRED,
                KnowledgeProposal.Status.REVALIDATION_DUE,
            )
        )
        .order_by("-published_at", "-created_at")[:20]
    ]
    has_changes = published is None or any(
        value["changed"] for value in changes.values()
    )
    return {
        "proposal_id": str(proposal.id),
        "entry_id": proposal.entry_id,
        "proposed_version": proposal.version,
        "published_version": published["version"] if published else None,
        "is_new": published is None,
        "has_changes": has_changes,
        "changes": changes,
        "content_diff": content_diff,
        "published": published,
        "proposed": proposed,
        "prior_versions": prior_versions,
    }


def list_knowledge_reviewers(engagement) -> list[dict]:
    """Engagement members who may review knowledge proposals."""
    users = {engagement.created_by_id: engagement.created_by}
    for membership in engagement.memberships.select_related("user"):
        users[membership.user_id] = membership.user
    reviewers = []
    for user in users.values():
        if not can_review_knowledge(user, engagement):
            continue
        membership = engagement.memberships.filter(user=user).first()
        role = membership.role if membership else "LEAD"
        reviewers.append({"username": user.get_username(), "role": role})
    return sorted(reviewers, key=lambda item: item["username"])


def _resolve_assignee(engagement, username: str, *, field: str, capability: str):
    username = (username or "").strip()
    if not username:
        return None, ""
    user = get_user_model().objects.filter(username=username, is_active=True).first()
    if user is None:
        raise ValidationError({field: f"Unknown user '{username}'."})
    if capability not in get_engagement_capabilities(user, engagement):
        raise ValidationError(
            {field: f"User '{username}' does not have the required engagement capability."}
        )
    return user, user.get_username()


def assign_proposal(
    *,
    proposal: KnowledgeProposal,
    actor,
    assigned_reviewer=_UNSET,
    owner=_UNSET,
    rationale: str = "",
):
    """Assign a reviewer and/or owner to a knowledge proposal."""
    engagement = proposal.engagement
    if not can_review_knowledge(actor, engagement):
        raise PermissionDenied(
            "You do not have permission to assign knowledge proposal ownership."
        )
    if assigned_reviewer is _UNSET and owner is _UNSET:
        raise ValidationError(
            {"detail": "Provide assigned_reviewer and/or owner."}
        )
    now = timezone.now()
    actor_name = _actor_name(actor)
    changes: dict = {}
    update_fields = ["updated_at"]
    with transaction.atomic():
        locked = KnowledgeProposal.objects.select_for_update().get(pk=proposal.pk)
        if assigned_reviewer is not _UNSET:
            user, name = _resolve_assignee(
                engagement,
                assigned_reviewer,
                field="assigned_reviewer",
                capability="knowledge.review",
            )
            changes["assigned_reviewer"] = {
                "before": locked.assigned_reviewer_name,
                "after": name,
            }
            locked.assigned_reviewer = user
            locked.assigned_reviewer_name = name
            locked.assigned_at = now if user is not None else None
            locked.assigned_by_name = actor_name
            update_fields.extend(
                [
                    "assigned_reviewer",
                    "assigned_reviewer_name",
                    "assigned_at",
                    "assigned_by_name",
                ]
            )
        if owner is not _UNSET:
            user, name = _resolve_assignee(
                engagement,
                owner,
                field="owner",
                capability="knowledge.propose",
            )
            changes["owner"] = {"before": locked.owner_name, "after": name}
            locked.owner = user
            locked.owner_name = name
            update_fields.extend(["owner", "owner_name"])
        locked.save(update_fields=update_fields)
        correlation_id = str(uuid.uuid4())
        _audit(
            proposal=locked,
            actor=actor,
            action=EngagementAuditEvent.Action.KNOWLEDGE_REVIEWER_ASSIGNED,
            summary=f"Knowledge proposal ownership updated: {locked.title}",
            details={
                "proposal_id": str(locked.id),
                "entry_id": locked.entry_id,
                "version": locked.version,
                "changes": changes,
                "assigned_by": actor_name,
            },
            rationale=rationale or "Knowledge proposal owner/reviewer updated.",
            correlation_id=correlation_id,
        )
        record_event(
            engagement=engagement,
            event_type="knowledge.assigned",
            actor=actor,
            payload={
                "proposal_id": str(locked.id),
                "entry_id": locked.entry_id,
                "version": locked.version,
                "assigned_reviewer": locked.assigned_reviewer_name,
                "owner": locked.owner_name,
                "summary": f"Knowledge proposal {locked.entry_id} ownership updated.",
            },
            correlation_id=correlation_id,
        )
    return locked


def retire_proposal(
    *,
    proposal: KnowledgeProposal,
    actor,
    rationale: str,
    git_service: GitStoreService | None = None,
) -> KnowledgeProposal:
    """Retire a published knowledge entry and remove its active Git artifact."""
    engagement = proposal.engagement
    if not can_review_knowledge(actor, engagement):
        raise PermissionDenied(
            "You do not have permission to retire knowledge entries."
        )
    rationale = (rationale or "").strip()
    if not rationale:
        raise ValidationError({"rationale": "A retirement rationale is required."})
    if proposal.status not in ACTIVE_PROPOSAL_STATUSES:
        raise ValidationError(
            {"status": "Only active published knowledge entries may be retired."}
        )
    if not proposal.git_path:
        raise ValidationError({"git_path": "Published Git path is missing."})
    git_service = git_service or GitStoreService()
    actor_name = _actor_name(actor)
    commit = git_service.delete_and_commit(
        relative_path=proposal.git_path,
        commit_message=(
            f"Retire knowledge entry {proposal.entry_id} v{proposal.version} "
            f"from engagement {engagement.slug}"
        ),
        author_name=actor_name,
        author_email=_actor_email(actor, actor_name),
    )
    now = timezone.now()
    correlation_id = str(uuid.uuid4())
    with transaction.atomic():
        locked = KnowledgeProposal.objects.select_for_update().get(pk=proposal.pk)
        if locked.status not in ACTIVE_PROPOSAL_STATUSES:
            raise ValidationError(
                {"status": "Knowledge entry was already retired or changed."}
            )
        locked.status = KnowledgeProposal.Status.RETIRED
        locked.retired_at = now
        locked.retired_by_name = actor_name
        locked.retirement_rationale = rationale
        locked.metadata = {
            **(locked.metadata or {}),
            "retired_commit_hash": commit.commit_hash,
            "retired_path": commit.relative_path,
        }
        locked.save(
            update_fields=[
                "status",
                "retired_at",
                "retired_by_name",
                "retirement_rationale",
                "metadata",
                "updated_at",
            ]
        )
        _audit(
            proposal=locked,
            actor=actor,
            action=EngagementAuditEvent.Action.KNOWLEDGE_RETIRED,
            summary=f"Knowledge entry retired: {locked.entry_id} v{locked.version}",
            details={
                "proposal_id": str(locked.id),
                "entry_id": locked.entry_id,
                "version": locked.version,
                "git_commit_hash": commit.commit_hash,
                "git_path": commit.relative_path,
                "retired_by": actor_name,
            },
            rationale=rationale,
            correlation_id=correlation_id,
        )
        record_event(
            engagement=engagement,
            event_type="knowledge.retired",
            actor=actor,
            payload={
                "proposal_id": str(locked.id),
                "entry_id": locked.entry_id,
                "version": locked.version,
                "git_commit_hash": commit.commit_hash,
                "summary": f"Knowledge entry {locked.entry_id} v{locked.version} retired.",
            },
            correlation_id=correlation_id,
        )
    return locked


def revalidate_proposal(
    *,
    proposal: KnowledgeProposal,
    actor,
    rationale: str = "",
    revalidation_interval_days: int | None = None,
) -> KnowledgeProposal:
    """Confirm a published knowledge entry is still valid and schedule next review."""
    engagement = proposal.engagement
    if not can_review_knowledge(actor, engagement):
        raise PermissionDenied(
            "You do not have permission to revalidate knowledge entries."
        )
    if proposal.status not in ACTIVE_PROPOSAL_STATUSES:
        raise ValidationError(
            {"status": "Only active published knowledge entries may be revalidated."}
        )
    interval = (
        revalidation_interval_days
        if revalidation_interval_days is not None
        else (proposal.revalidation_interval_days or _default_revalidation_interval(proposal.category))
    )
    if interval <= 0 or interval > 3650:
        raise ValidationError(
            {"revalidation_interval_days": "Interval must be between 1 and 3650 days."}
        )
    now = timezone.now()
    next_due = now + timedelta(days=interval)
    actor_name = _actor_name(actor)
    correlation_id = str(uuid.uuid4())
    with transaction.atomic():
        locked = KnowledgeProposal.objects.select_for_update().get(pk=proposal.pk)
        if locked.status not in ACTIVE_PROPOSAL_STATUSES:
            raise ValidationError(
                {"status": "Knowledge entry was retired or changed."}
            )
        locked.status = KnowledgeProposal.Status.PUBLISHED
        locked.last_revalidated_at = now
        locked.review_due_at = next_due
        locked.revalidation_interval_days = interval
        locked.metadata = {
            **(locked.metadata or {}),
            "last_revalidated_by": actor_name,
            "review_due_at": next_due.isoformat(),
        }
        locked.save(
            update_fields=[
                "status",
                "last_revalidated_at",
                "review_due_at",
                "revalidation_interval_days",
                "metadata",
                "updated_at",
            ]
        )
        _audit(
            proposal=locked,
            actor=actor,
            action=EngagementAuditEvent.Action.KNOWLEDGE_REVALIDATED,
            summary=f"Knowledge entry revalidated: {locked.entry_id} v{locked.version}",
            details={
                "proposal_id": str(locked.id),
                "entry_id": locked.entry_id,
                "version": locked.version,
                "git_commit_hash": locked.git_commit_hash,
                "revalidation_interval_days": interval,
                "next_review_due_at": next_due.isoformat(),
                "revalidated_by": actor_name,
            },
            rationale=rationale or "Knowledge entry confirmed still valid.",
            correlation_id=correlation_id,
        )
        record_event(
            engagement=engagement,
            event_type="knowledge.revalidated",
            actor=actor,
            payload={
                "proposal_id": str(locked.id),
                "entry_id": locked.entry_id,
                "version": locked.version,
                "next_review_due_at": next_due.isoformat(),
                "summary": f"Knowledge entry {locked.entry_id} v{locked.version} revalidated.",
            },
            correlation_id=correlation_id,
        )
    return locked


def flag_revalidation_due(
    *,
    proposal: KnowledgeProposal,
    actor,
    rationale: str = "",
) -> KnowledgeProposal:
    """Manually mark a published entry as requiring revalidation."""
    engagement = proposal.engagement
    if not can_review_knowledge(actor, engagement):
        raise PermissionDenied(
            "You do not have permission to flag knowledge entries for revalidation."
        )
    if proposal.status != KnowledgeProposal.Status.PUBLISHED:
        raise ValidationError(
            {"status": "Only published knowledge entries may be flagged for revalidation."}
        )
    now = timezone.now()
    correlation_id = str(uuid.uuid4())
    with transaction.atomic():
        locked = KnowledgeProposal.objects.select_for_update().get(pk=proposal.pk)
        if locked.status != KnowledgeProposal.Status.PUBLISHED:
            raise ValidationError({"status": "Knowledge entry status changed."})
        locked.status = KnowledgeProposal.Status.REVALIDATION_DUE
        if locked.review_due_at is None or locked.review_due_at > now:
            locked.review_due_at = now
        locked.save(update_fields=["status", "review_due_at", "updated_at"])
        _audit(
            proposal=locked,
            actor=actor,
            action=EngagementAuditEvent.Action.KNOWLEDGE_REVALIDATION_DUE,
            summary=f"Knowledge entry revalidation due: {locked.entry_id} v{locked.version}",
            details={
                "proposal_id": str(locked.id),
                "entry_id": locked.entry_id,
                "version": locked.version,
                "git_commit_hash": locked.git_commit_hash,
                "review_due_at": locked.review_due_at.isoformat(),
            },
            rationale=rationale or "Knowledge entry flagged for revalidation.",
            correlation_id=correlation_id,
        )
        record_event(
            engagement=engagement,
            event_type="knowledge.revalidation_due",
            actor=actor,
            payload={
                "proposal_id": str(locked.id),
                "entry_id": locked.entry_id,
                "version": locked.version,
                "summary": f"Knowledge entry {locked.entry_id} v{locked.version} needs revalidation.",
            },
            correlation_id=correlation_id,
        )
    return locked


def mark_due_revalidations(*, now=None, actor=None, limit: int = 1000) -> int:
    """Flag published knowledge entries whose scheduled revalidation is due."""
    now = now or timezone.now()
    due_ids = list(
        KnowledgeProposal.objects.filter(
            status=KnowledgeProposal.Status.PUBLISHED,
            review_due_at__isnull=False,
            review_due_at__lte=now,
        )
        .order_by("review_due_at", "id")
        .values_list("id", flat=True)[:limit]
    )
    marked = 0
    for proposal_id in due_ids:
        correlation_id = str(uuid.uuid4())
        with transaction.atomic():
            locked = (
                KnowledgeProposal.objects.select_for_update()
                .select_related("engagement")
                .filter(pk=proposal_id)
                .first()
            )
            if (
                locked is None
                or locked.status != KnowledgeProposal.Status.PUBLISHED
                or locked.review_due_at is None
                or locked.review_due_at > now
            ):
                continue
            locked.status = KnowledgeProposal.Status.REVALIDATION_DUE
            locked.save(update_fields=["status", "updated_at"])
            _audit(
                proposal=locked,
                actor=actor,
                action=EngagementAuditEvent.Action.KNOWLEDGE_REVALIDATION_DUE,
                summary=f"Knowledge entry revalidation due: {locked.entry_id} v{locked.version}",
                details={
                    "proposal_id": str(locked.id),
                    "entry_id": locked.entry_id,
                    "version": locked.version,
                    "git_commit_hash": locked.git_commit_hash,
                    "review_due_at": locked.review_due_at.isoformat(),
                    "automatic": True,
                },
                rationale="Scheduled revalidation interval elapsed.",
                correlation_id=correlation_id,
            )
            record_event(
                engagement=locked.engagement,
                event_type="knowledge.revalidation_due",
                actor=actor,
                payload={
                    "proposal_id": str(locked.id),
                    "entry_id": locked.entry_id,
                    "version": locked.version,
                    "review_due_at": locked.review_due_at.isoformat(),
                    "summary": f"Knowledge entry {locked.entry_id} v{locked.version} needs revalidation.",
                },
                correlation_id=correlation_id,
            )
            marked += 1
    return marked


def _effective_lifecycle(proposal: KnowledgeProposal | None, now) -> str:
    if proposal is None:
        return KnowledgeProposal.Status.PUBLISHED
    if (
        proposal.status == KnowledgeProposal.Status.PUBLISHED
        and proposal.review_due_at is not None
        and proposal.review_due_at <= now
    ):
        return KnowledgeProposal.Status.REVALIDATION_DUE
    return proposal.status


def _lifecycle_fields(proposal: KnowledgeProposal | None, lifecycle_status: str, now) -> dict:
    return {
        "lifecycle_status": lifecycle_status,
        "proposal_id": str(proposal.id) if proposal else None,
        "owner": proposal.owner_name if proposal else "",
        "assigned_reviewer": proposal.assigned_reviewer_name if proposal else "",
        "supersedes": str(proposal.supersedes_id) if proposal and proposal.supersedes_id else None,
        "superseded_by": (
            str(proposal.superseded_by_id)
            if proposal and proposal.superseded_by_id
            else None
        ),
        "retired_at": (
            proposal.retired_at.isoformat()
            if proposal and proposal.retired_at
            else None
        ),
        "retired_by": proposal.retired_by_name if proposal else "",
        "retirement_rationale": proposal.retirement_rationale if proposal else "",
        "last_revalidated_at": (
            proposal.last_revalidated_at.isoformat()
            if proposal and proposal.last_revalidated_at
            else None
        ),
        "review_due_at": (
            proposal.review_due_at.isoformat()
            if proposal and proposal.review_due_at
            else None
        ),
        "revalidation_interval_days": (
            proposal.revalidation_interval_days if proposal else 0
        ),
        "published_at": (
            proposal.published_at.isoformat()
            if proposal and proposal.published_at
            else None
        ),
    }


def _proposal_catalog_entry(proposal: KnowledgeProposal, lifecycle_status: str, now) -> dict:
    return {
        "id": proposal.entry_id,
        "version": proposal.version,
        "title": proposal.title,
        "category": proposal.category,
        "summary": proposal.summary,
        "content": proposal.content,
        "tags": list(proposal.tags or []),
        "safety_notes": list(proposal.safety_notes or []),
        "provenance": dict(proposal.provenance or {}),
        "path": proposal.git_path,
        "commit_hash": proposal.git_commit_hash,
        **_lifecycle_fields(proposal, lifecycle_status, now),
    }


def catalog_entries(
    git_service: GitStoreService | None = None,
    *,
    query: str = "",
    category: str = "",
    tag: str = "",
    lifecycle: str = "active",
    user=None,
) -> list[dict]:
    """Search and filter published knowledge plus lifecycle history snapshots."""
    lifecycle = (lifecycle or "active").lower()
    if lifecycle not in CATALOG_LIFECYCLES:
        raise ValidationError(
            {"lifecycle": f"Unsupported lifecycle. Use one of: {', '.join(CATALOG_LIFECYCLES)}."}
        )
    git_service = git_service or GitStoreService()
    registry = CatalogRegistry(git_service)
    entries = registry.load_knowledge()
    now = timezone.now()

    all_proposals = list(
        KnowledgeProposal.objects.select_related("owner", "assigned_reviewer")
    )
    by_pair: dict[tuple[str, str], KnowledgeProposal] = {}
    for proposal in all_proposals:
        key = (proposal.entry_id, proposal.version)
        existing = by_pair.get(key)
        if existing is None or proposal.created_at >= existing.created_at:
            by_pair[key] = proposal

    active_entries: list[dict] = []
    for artifact in sorted(entries.values(), key=lambda item: item.artifact_id):
        data = artifact.data
        proposal = by_pair.get((artifact.artifact_id, artifact.version))
        effective = _effective_lifecycle(proposal, now)
        active_entries.append(
            {
                "id": artifact.artifact_id,
                "version": artifact.version,
                "title": data.get("title", ""),
                "category": data.get("category", ""),
                "summary": data.get("summary", ""),
                "content": data.get("content", ""),
                "tags": list(data.get("tags", []) or []),
                "safety_notes": list(data.get("safety_notes", []) or []),
                "provenance": dict(data.get("provenance", {}) or {}),
                "path": artifact.relative_path,
                "commit_hash": artifact.git_commit_hash,
                **_lifecycle_fields(proposal, effective, now),
            }
        )

    historical_qs = KnowledgeProposal.objects.select_related(
        "owner", "assigned_reviewer"
    )
    if user is not None:
        historical_qs = historical_qs.filter(
            engagement__in=accessible_engagements(user)
        )

    history_entries: list[dict] = []
    if lifecycle == "superseded":
        history_qs = historical_qs.filter(
            status=KnowledgeProposal.Status.SUPERSEDED
        ).order_by("-updated_at", "-created_at")
        history_entries = [
            _proposal_catalog_entry(
                proposal, KnowledgeProposal.Status.SUPERSEDED, now
            )
            for proposal in history_qs
        ]
        result = history_entries
    elif lifecycle == "retired":
        history_qs = historical_qs.filter(
            status=KnowledgeProposal.Status.RETIRED
        ).order_by("-retired_at", "-created_at")
        history_entries = [
            _proposal_catalog_entry(proposal, KnowledgeProposal.Status.RETIRED, now)
            for proposal in history_qs
        ]
        result = history_entries
    elif lifecycle == "revalidation_due":
        due_proposals = historical_qs.filter(
            status__in=(
                KnowledgeProposal.Status.REVALIDATION_DUE,
                KnowledgeProposal.Status.PUBLISHED,
            )
        ).filter(
            models.Q(status=KnowledgeProposal.Status.REVALIDATION_DUE)
            | models.Q(review_due_at__lte=now)
        )
        result = [
            entry
            for entry in active_entries
            if entry["lifecycle_status"] == KnowledgeProposal.Status.REVALIDATION_DUE
        ]
        active_keys = {(entry["id"], entry["version"]) for entry in result}
        for proposal in due_proposals.order_by("review_due_at", "created_at"):
            key = (proposal.entry_id, proposal.version)
            if key in active_keys:
                continue
            result.append(
                _proposal_catalog_entry(
                    proposal,
                    _effective_lifecycle(proposal, now),
                    now,
                )
            )
    elif lifecycle == "all":
        active_keys = {(entry["id"], entry["version"]) for entry in active_entries}
        historical = historical_qs.filter(
            status__in=(
                KnowledgeProposal.Status.SUPERSEDED,
                KnowledgeProposal.Status.RETIRED,
            )
        ).order_by("-updated_at", "-created_at")
        result = list(active_entries)
        for proposal in historical:
            if (proposal.entry_id, proposal.version) in active_keys:
                continue
            result.append(
                _proposal_catalog_entry(
                    proposal,
                    _effective_lifecycle(proposal, now),
                    now,
                )
            )
    elif lifecycle == "published":
        result = [
            entry
            for entry in active_entries
            if entry["lifecycle_status"] == KnowledgeProposal.Status.PUBLISHED
        ]
    else:  # active
        result = active_entries

    query_text = (query or "").strip().lower()
    category_filter = (category or "").strip()
    tag_filter = (tag or "").strip().lower()

    def matches(entry: dict) -> bool:
        if category_filter and entry.get("category") != category_filter:
            return False
        if tag_filter:
            tags = [str(item).lower() for item in entry.get("tags", [])]
            if tag_filter not in tags:
                return False
        if query_text:
            haystack = " ".join(
                [
                    str(entry.get("id", "")),
                    str(entry.get("version", "")),
                    str(entry.get("title", "")),
                    str(entry.get("category", "")),
                    str(entry.get("summary", "")),
                    str(entry.get("content", "")),
                    " ".join(str(item) for item in entry.get("tags", [])),
                    str(entry.get("lifecycle_status", "")),
                    str(entry.get("owner", "")),
                    str(entry.get("assigned_reviewer", "")),
                    str((entry.get("provenance") or {}).get("source", "")),
                    str((entry.get("provenance") or {}).get("engagement_slug", "")),
                ]
            ).lower()
            if query_text not in haystack:
                return False
        return True

    return [entry for entry in result if matches(entry)]
