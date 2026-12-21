"""Versioned knowledge proposal validation, review, and Git publishing."""

from __future__ import annotations

import re
import uuid

import yaml
from apps.accounts.permissions import can_propose_knowledge, can_review_knowledge
from apps.engagements.audit import record_audit_event
from apps.engagements.models import Engagement, EngagementAuditEvent
from apps.events.services import record_event
from apps.findings.models import Finding
from apps.gitstore.catalog import CatalogRegistry
from apps.gitstore.service import GitStoreService
from django.db import transaction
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

_SEMVER_RE = re.compile(r"^(\d+)\.(\d+)\.(\d+)$")


def _version_tuple(version: str) -> tuple[int, int, int]:
    match = _SEMVER_RE.fullmatch(version or "")
    if not match:
        raise ValidationError({"version": "Version must use semantic versioning."})
    return tuple(int(part) for part in match.groups())


def _knowledge_validator(git_service: GitStoreService) -> Draft202012Validator:
    schema = git_service.read_text("schemas/knowledge.schema.json")
    import json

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
        status__in=[
            KnowledgeProposal.Status.PENDING_REVIEW,
            KnowledgeProposal.Status.PUBLISHED,
        ],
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
    correlation_id = str(uuid.uuid4())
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
            submitted_by_name=_actor_name(actor),
            submitted_at=now,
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
        catalog_entries = catalog.load_knowledge()
        expected_path = (
            f"knowledge-base/{CATEGORY_DIRECTORIES[proposal.category]}/{proposal.entry_id}.yaml"
        )
        existing = catalog_entries.get(proposal.entry_id)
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
            author_email=(
                getattr(actor, "email", "") or f"{reviewer_name}@metis.local"
            ),
        )
        with transaction.atomic():
            locked = KnowledgeProposal.objects.select_for_update().get(pk=proposal.pk)
            if locked.status != KnowledgeProposal.Status.PENDING_REVIEW:
                raise ValidationError(
                    {"status": "Proposal was already reviewed by another actor."}
                )
            locked.status = KnowledgeProposal.Status.PUBLISHED
            locked.provenance = payload["provenance"]
            locked.reviewed_by = actor if getattr(actor, "is_authenticated", False) else None
            locked.reviewed_by_name = reviewer_name
            locked.reviewed_at = now
            locked.review_rationale = rationale
            locked.git_commit_hash = commit.commit_hash
            locked.git_path = commit.relative_path
            locked.published_at = now
            locked.metadata = {
                **(locked.metadata or {}),
                "schema_validated": True,
                "published_commit_hash": commit.commit_hash,
                "published_path": commit.relative_path,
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


def catalog_entries(git_service: GitStoreService | None = None) -> list[dict]:
    registry = CatalogRegistry(git_service)
    entries = registry.load_knowledge()
    return [
        {
            "id": artifact.artifact_id,
            "version": artifact.version,
            "title": artifact.data.get("title", ""),
            "category": artifact.data.get("category", ""),
            "summary": artifact.data.get("summary", ""),
            "tags": artifact.data.get("tags", []),
            "safety_notes": artifact.data.get("safety_notes", []),
            "provenance": artifact.data.get("provenance", {}),
            "path": artifact.relative_path,
            "commit_hash": artifact.git_commit_hash,
        }
        for artifact in sorted(entries.values(), key=lambda item: item.artifact_id)
    ]
