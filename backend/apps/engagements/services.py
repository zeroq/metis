"""Engagement and scope mutation services.

Business rules live here (AGENTS.md §3.1): authorization-dependent mutations
persist an audit event, and every state change writes the versioned engagement
document through the dedicated Git service (AGENTS.md §6).
"""

import logging
import uuid

import yaml
from apps.events.services import record_event
from apps.gitstore.service import GitStoreService
from django.db import IntegrityError, transaction
from rest_framework.exceptions import PermissionDenied, ValidationError

from .audit import record_audit_event
from .models import (
    Engagement,
    EngagementAuditEvent,
    EngagementDeletionAudit,
    EngagementMembership,
    ScopeRule,
)
from .validators import (
    validate_autonomy_policy,
    validate_completion_policy,
    validate_evidence_policy,
    validate_execution_policy,
    validate_model_policy,
    validate_scope_pattern,
)

logger = logging.getLogger(__name__)

_ACTIVE_TASK_STATUSES = (
    "QUEUED",
    "CLAIMED",
    "RUNNING",
    "WAITING_FOR_INPUT",
    "WAITING_FOR_APPROVAL",
    "PAUSED",
)
_ACTIVE_AGENT_RUN_STATUSES = (
    "CLAIMED",
    "RUNNING",
    "WAITING_FOR_INPUT",
    "WAITING_FOR_APPROVAL",
)


class EngagementDeletionBlocked(Exception):
    """Raised when permanent deletion is blocked by active work or holds."""

    def __init__(self, message: str, *, blocking: dict | None = None) -> None:
        super().__init__(message)
        self.blocking = blocking or {}


def _username(user) -> str:
    if user is None:
        return "metis"
    return user.get_username()


def _author(actor) -> tuple[str, str]:
    if actor is None:
        return "METIS", "metis@metis.local"
    name = (actor.get_full_name() or "").strip() or _username(actor)
    email = getattr(actor, "email", "") or f"{_username(actor)}@metis.local"
    return name, email


def _plain(value):
    return value.value if hasattr(value, "value") else value


def _rule_snapshot(rule: ScopeRule) -> dict:
    return {
        "id": str(rule.id),
        "rule_type": _plain(rule.rule_type),
        "target_kind": _plain(rule.target_kind),
        "pattern": rule.pattern,
        "notes": rule.notes,
        "added_by": _username(rule.added_by) if rule.added_by_id else None,
    }


def build_engagement_document(
    engagement: Engagement,
    *,
    scope_rules: list[ScopeRule],
    memberships: list[EngagementMembership],
) -> dict:
    return {
        "schema_version": 1,
        "id": str(engagement.id),
        "slug": engagement.slug,
        "name": engagement.name,
        "description": engagement.description,
        "status": _plain(engagement.status),
        "allowed_tools": [_plain(tool) for tool in (engagement.allowed_tools or [])],
        "execution_policy": engagement.execution_policy or {},
        "autonomy_policy": engagement.autonomy_policy or {},
        "model_policy": engagement.model_policy or {},
        "evidence_policy": engagement.evidence_policy or {},
        "completion_policy": engagement.completion_policy or {},
        "created_by": _username(engagement.created_by),
        "memberships": [
            {
                "user_id": str(membership.user_id),
                "username": _username(membership.user),
                "role": _plain(membership.role),
            }
            for membership in sorted(memberships, key=lambda item: _username(item.user))
        ],
        "scope_rules": [
            _rule_snapshot(rule) for rule in sorted(scope_rules, key=lambda item: str(item.id))
        ],
    }


def _commit_document(
    engagement: Engagement,
    *,
    scope_rules: list[ScopeRule],
    memberships: list[EngagementMembership],
    actor,
    message: str,
) -> str:
    document = build_engagement_document(
        engagement, scope_rules=scope_rules, memberships=memberships
    )
    content = yaml.safe_dump(document, sort_keys=True, allow_unicode=True)
    author_name, author_email = _author(actor)
    result = GitStoreService().write_and_commit(
        relative_path=f"engagements/{engagement.slug}/engagement.yaml",
        content=content,
        commit_message=message,
        author_name=author_name,
        author_email=author_email,
    )
    return result.commit_hash


def _audit(
    engagement: Engagement,
    actor,
    action: str,
    *,
    target_type: str,
    target_id: str,
    summary: str,
    details: dict | None = None,
    rationale: str = "",
    correlation_id: str | None = None,
) -> EngagementAuditEvent:
    return record_audit_event(
        engagement=engagement,
        actor=actor,
        action=action,
        target_type=target_type,
        target_id=target_id,
        summary=summary,
        details=details or {},
        rationale=rationale,
        correlation_id=correlation_id,
    )


def _memberships(engagement: Engagement) -> list[EngagementMembership]:
    return list(engagement.memberships.select_related("user"))


def _scope_rules(engagement: Engagement) -> list[ScopeRule]:
    return list(engagement.scope_rules.select_related("added_by"))


def create_engagement(*, actor, data: dict) -> Engagement:
    if "execution_policy" in data:
        validate_execution_policy(data["execution_policy"])
    if "autonomy_policy" in data:
        validate_autonomy_policy(data["autonomy_policy"])
    if "model_policy" in data:
        validate_model_policy(data["model_policy"])
    if "evidence_policy" in data:
        validate_evidence_policy(data["evidence_policy"])
    if "completion_policy" in data:
        validate_completion_policy(data["completion_policy"])

    engagement = Engagement(
        id=uuid.uuid4(),
        slug=data["slug"],
        name=data["name"],
        description=data.get("description", ""),
        status=data.get("status", Engagement.Status.DRAFT),
        allowed_tools=data.get("allowed_tools", []),
        execution_policy=data.get("execution_policy") or _default_policy(),
        autonomy_policy=data.get("autonomy_policy") or _default_autonomy_policy(),
        model_policy=data.get("model_policy") or _default_model_policy(),
        evidence_policy=data.get("evidence_policy") or _default_evidence_policy(),
        completion_policy=(
            data.get("completion_policy") or _default_completion_policy()
        ),
        created_by=actor,
    )
    membership = EngagementMembership(engagement=engagement, user=actor, role="LEAD")

    commit_hash = _commit_document(
        engagement,
        scope_rules=[],
        memberships=[membership],
        actor=actor,
        message=f"Create engagement {engagement.slug}",
    )
    engagement.git_commit_hash = commit_hash

    correlation_id = str(uuid.uuid4())
    summary = f"Created engagement '{engagement.slug}' with initial scope."
    details = {
        "slug": engagement.slug,
        "name": engagement.name,
        "status": engagement.status,
        "git_commit_hash": commit_hash,
    }
    try:
        with transaction.atomic():
            engagement.save()
            membership.save()
            _audit(
                engagement,
                actor,
                EngagementAuditEvent.Action.ENGAGEMENT_CREATED,
                target_type="engagement",
                target_id=str(engagement.id),
                summary=summary,
                details=details,
                correlation_id=correlation_id,
            )
            record_event(
                engagement=engagement,
                event_type="engagement.created",
                actor=actor,
                payload={**details, "summary": summary},
                correlation_id=correlation_id,
            )
    except IntegrityError as exc:
        raise ValidationError({"slug": "An engagement with this slug already exists."}) from exc
    return engagement


def _default_policy() -> dict:
    from .models import default_execution_policy

    return default_execution_policy()


def _default_autonomy_policy() -> dict:
    from .models import default_autonomy_policy

    return default_autonomy_policy()


def _default_model_policy() -> dict:
    from .models import default_model_policy

    return default_model_policy()


def _default_evidence_policy() -> dict:
    from .models import default_evidence_policy

    return default_evidence_policy()


def _default_completion_policy() -> dict:
    from .models import default_completion_policy

    return default_completion_policy()


def update_engagement(*, engagement: Engagement, actor, changes: dict) -> Engagement:
    updates = {key: value for key, value in changes.items() if key in {
        "name",
        "description",
        "status",
        "allowed_tools",
        "execution_policy",
        "autonomy_policy",
        "model_policy",
        "evidence_policy",
        "completion_policy",
    }}
    if "execution_policy" in updates:
        validate_execution_policy(updates["execution_policy"])
    if "autonomy_policy" in updates:
        validate_autonomy_policy(updates["autonomy_policy"])
    if "model_policy" in updates:
        validate_model_policy(updates["model_policy"])
    if "evidence_policy" in updates:
        validate_evidence_policy(updates["evidence_policy"])
    if "completion_policy" in updates:
        validate_completion_policy(updates["completion_policy"])
    if (
        "status" in updates
        and updates["status"] == Engagement.Status.COMPLETED
        and engagement.status != Engagement.Status.COMPLETED
    ):
        from apps.agents.assessment_coverage import compute_assessment_coverage

        snapshot = compute_assessment_coverage(
            engagement,
            completion_policy=updates.get(
                "completion_policy", engagement.completion_policy
            ),
        )
        if not snapshot["completion"]["can_complete"]:
            reasons = snapshot["completion"]["blocking_reasons"]
            raise ValidationError(
                {
                    "status": (
                        "Engagement cannot be marked COMPLETED while required "
                        "coverage is incomplete or blocking gates remain: "
                        + "; ".join(reasons[:10])
                    )
                }
            )

    before = {key: getattr(engagement, key) for key in updates}
    changed = {key: value for key, value in updates.items() if before[key] != value}
    if not changed:
        return engagement

    for key, value in changed.items():
        setattr(engagement, key, value)

    scope_rules = _scope_rules(engagement)
    memberships = _memberships(engagement)
    commit_hash = _commit_document(
        engagement,
        scope_rules=scope_rules,
        memberships=memberships,
        actor=actor,
        message=f"Update engagement {engagement.slug}",
    )
    engagement.git_commit_hash = commit_hash

    correlation_id = str(uuid.uuid4())
    def advance_workflow():
        from apps.agents.autonomy import kickoff_engagement

        return kickoff_engagement(engagement=engagement, actor=actor)

    try:
        with transaction.atomic():
            engagement.save()
            if (
                "status" in changed
                and changed["status"] == Engagement.Status.ACTIVE
            ):
                advance_workflow()
            detail_changes = {
                key: {
                    "before": _json_value(before[key]),
                    "after": _json_value(value),
                }
                for key, value in changed.items()
            }
            if "model_policy" in changed:
                _audit(
                    engagement,
                    actor,
                    EngagementAuditEvent.Action.MODEL_POLICY_UPDATED,
                    target_type="engagement",
                    target_id=str(engagement.id),
                    summary=f"Updated model routing policy for engagement '{engagement.slug}'.",
                    details={
                        "before": _json_value(before["model_policy"]),
                        "after": _json_value(changed["model_policy"]),
                        "git_commit_hash": commit_hash,
                    },
                    correlation_id=correlation_id,
                )
            if "status" in changed:
                status_summary = (
                    f"Changed engagement '{engagement.slug}' status "
                    f"from {before['status']} to {changed['status']}."
                )
                _audit(
                    engagement,
                    actor,
                    EngagementAuditEvent.Action.ENGAGEMENT_STATUS_CHANGED,
                    target_type="engagement",
                    target_id=str(engagement.id),
                    summary=status_summary,
                    details={
                        "before": before["status"],
                        "after": changed["status"],
                        "git_commit_hash": commit_hash,
                    },
                    correlation_id=correlation_id,
                )
                record_event(
                    engagement=engagement,
                    event_type="engagement.status_changed",
                    actor=actor,
                    payload={
                        "before": before["status"],
                        "after": changed["status"],
                        "git_commit_hash": commit_hash,
                        "summary": status_summary,
                    },
                    correlation_id=correlation_id,
                )
            if set(changed) - {"status"}:
                update_summary = f"Updated engagement '{engagement.slug}'."
                _audit(
                    engagement,
                    actor,
                    EngagementAuditEvent.Action.ENGAGEMENT_UPDATED,
                    target_type="engagement",
                    target_id=str(engagement.id),
                    summary=update_summary,
                    details={**detail_changes, "git_commit_hash": commit_hash},
                    correlation_id=correlation_id,
                )
                record_event(
                    engagement=engagement,
                    event_type="engagement.updated",
                    actor=actor,
                    payload={
                        "changes": detail_changes,
                        "git_commit_hash": commit_hash,
                        "summary": update_summary,
                    },
                    correlation_id=correlation_id,
                )
    except IntegrityError as exc:
        raise ValidationError({"detail": "Engagement update violated a uniqueness constraint."}) from exc
    return engagement


def _json_value(value):
    if isinstance(value, uuid.UUID):
        return str(value)
    return value


def archive_engagement(*, engagement: Engagement, actor) -> Engagement:
    if engagement.status == Engagement.Status.ARCHIVED:
        return engagement
    before = _plain(engagement.status)
    engagement.status = Engagement.Status.ARCHIVED.value
    commit_hash = _commit_document(
        engagement,
        scope_rules=_scope_rules(engagement),
        memberships=_memberships(engagement),
        actor=actor,
        message=f"Archive engagement {engagement.slug}",
    )
    engagement.git_commit_hash = commit_hash
    correlation_id = str(uuid.uuid4())
    archive_summary = (
        f"Archived engagement '{engagement.slug}' (soft delete; was {before})."
    )
    archive_details = {
        "before": before,
        "after": Engagement.Status.ARCHIVED.value,
        "git_commit_hash": commit_hash,
    }
    with transaction.atomic():
        engagement.save()
        _audit(
            engagement,
            actor,
            EngagementAuditEvent.Action.ENGAGEMENT_ARCHIVED,
            target_type="engagement",
            target_id=str(engagement.id),
            summary=archive_summary,
            details=archive_details,
            correlation_id=correlation_id,
        )
        record_event(
            engagement=engagement,
            event_type="engagement.archived",
            actor=actor,
            payload={**archive_details, "summary": archive_summary},
            correlation_id=correlation_id,
        )
    return engagement


def _deletion_blockers(engagement: Engagement) -> dict:
    from apps.agents.models import AgentRun
    from apps.approvals.models import ApprovalRequest
    from apps.evidence.models import EvidenceLegalHold
    from apps.executions.models import ToolInvocation
    from apps.tasks.models import Task

    counts = {
        "active_tasks": Task.objects.filter(
            engagement=engagement, status__in=_ACTIVE_TASK_STATUSES
        ).count(),
        "active_agent_runs": AgentRun.objects.filter(
            engagement=engagement, status__in=_ACTIVE_AGENT_RUN_STATUSES
        ).count(),
        "pending_approvals": ApprovalRequest.objects.filter(
            engagement=engagement, status=ApprovalRequest.Status.PENDING
        ).count(),
        "active_tool_invocations": ToolInvocation.objects.filter(
            engagement=engagement, status=ToolInvocation.Status.RUNNING
        ).count(),
        "active_legal_holds": EvidenceLegalHold.objects.filter(
            engagement=engagement, active=True
        ).count(),
    }
    return {key: value for key, value in counts.items() if value}


def _deletion_blocked_error(engagement: Engagement, blocking: dict) -> EngagementDeletionBlocked:
    labels = {
        "active_tasks": "active task(s)",
        "active_agent_runs": "active agent run(s)",
        "pending_approvals": "pending approval(s)",
        "active_tool_invocations": "running tool invocation(s)",
        "active_legal_holds": "active legal hold(s)",
    }
    details = ", ".join(
        f"{count} {labels.get(key, key)}" for key, count in blocking.items()
    )
    return EngagementDeletionBlocked(
        (
            f"Cannot permanently delete engagement '{engagement.slug}': {details}. "
            "Stop or cancel active work, resolve pending approvals, and release "
            "active legal holds first."
        ),
        blocking=blocking,
    )


def _deletion_counts(engagement: Engagement) -> dict:
    """Count cascaded rows before deletion for the platform audit record."""
    from django.db import models as django_models

    counts: dict[str, int] = {"engagements.Engagement": 1}
    for relation in engagement._meta.related_objects:
        if not (getattr(relation, "one_to_many", False) or getattr(relation, "one_to_one", False)):
            continue
        if relation.field.remote_field.on_delete is not django_models.CASCADE:
            continue
        model = relation.related_model
        count = model._default_manager.filter(
            **{relation.field.name: engagement}
        ).count()
        if count:
            counts[model._meta.label] = count
    return counts


def _delete_engagement_git_workspace(engagement: Engagement, actor):
    git_service = GitStoreService()
    relative_path = f"engagements/{engagement.slug}"
    target = git_service.resolve_repo_path(relative_path)
    if not target.exists():
        return None
    author_name, author_email = _author(actor)
    return git_service.delete_directory_and_commit(
        relative_path=relative_path,
        commit_message=f"Permanently delete engagement {engagement.slug}",
        author_name=author_name,
        author_email=author_email,
    )


def permanently_delete_engagement(
    *, engagement: Engagement, actor, confirmation_slug: str
) -> EngagementDeletionAudit:
    """Permanently delete an engagement, its records, and its stored artifacts.

    Requires lead/creator/staff authorization and an exact typed-slug
    confirmation. Refuses while active work, pending approvals, or legal holds
    exist. Engagement-scoped rows cascade; evidence binaries and the versioned
    engagement Git directory are removed before the database row is deleted.
    A sanitized platform audit row is retained after deletion.
    """
    from apps.accounts.permissions import can_delete_engagement
    from apps.evidence.storage import LocalEvidenceStorage

    if not can_delete_engagement(actor, engagement):
        raise PermissionDenied(
            "Only engagement leads, creators, or staff may permanently delete "
            "an engagement."
        )
    if not isinstance(confirmation_slug, str) or confirmation_slug != engagement.slug:
        raise ValidationError(
            {
                "confirmation_slug": (
                    "Type the engagement slug exactly to confirm permanent deletion."
                )
            }
        )

    blocking = _deletion_blockers(engagement)
    if blocking:
        raise _deletion_blocked_error(engagement, blocking)

    # External side effects happen outside the database transaction
    # (AGENTS.md §3.1); failures abort before any database rows are removed.
    git_result = _delete_engagement_git_workspace(engagement, actor)
    LocalEvidenceStorage().delete_engagement_data(engagement.slug)

    correlation_id = str(uuid.uuid4())
    with transaction.atomic():
        locked = Engagement.objects.select_for_update().get(pk=engagement.pk)
        blocking = _deletion_blockers(locked)
        if blocking:
            raise _deletion_blocked_error(locked, blocking)
        counts = _deletion_counts(locked)
        deletion_audit = EngagementDeletionAudit.objects.create(
            engagement_id=locked.id,
            engagement_slug=locked.slug,
            actor=actor if getattr(actor, "is_authenticated", False) else None,
            actor_username=_username(actor)[:160],
            deleted_counts=counts,
            git_commit_hash=git_result.commit_hash if git_result else "",
            correlation_id=correlation_id,
        )
        locked.delete()
    logger.info(
        "Permanently deleted engagement %s (id=%s) by %s; counts=%s git_commit=%s",
        deletion_audit.engagement_slug,
        deletion_audit.engagement_id,
        deletion_audit.actor_username,
        deletion_audit.deleted_counts,
        deletion_audit.git_commit_hash,
        extra={
            "engagement_id": str(deletion_audit.engagement_id),
            "engagement_slug": deletion_audit.engagement_slug,
            "actor": deletion_audit.actor_username,
            "correlation_id": correlation_id,
        },
    )
    return deletion_audit


def _assert_unique_rule(
    *, engagement: Engagement, rule_type: str, target_kind: str, pattern: str, exclude_id=None
) -> None:
    query = ScopeRule.objects.filter(
        engagement=engagement,
        rule_type=rule_type,
        target_kind=target_kind,
        pattern=pattern,
    )
    if exclude_id is not None:
        query = query.exclude(id=exclude_id)
    if query.exists():
        raise ValidationError(
            {"pattern": "A scope rule with this type, kind, and pattern already exists."}
        )


def add_scope_rule(*, engagement: Engagement, actor, data: dict) -> ScopeRule:
    pattern = validate_scope_pattern(data["target_kind"], data["pattern"])
    _assert_unique_rule(
        engagement=engagement,
        rule_type=data.get("rule_type", ScopeRule.RuleType.ALLOW),
        target_kind=data["target_kind"],
        pattern=pattern,
    )

    rule = ScopeRule(
        id=uuid.uuid4(),
        engagement=engagement,
        rule_type=data.get("rule_type", ScopeRule.RuleType.ALLOW),
        target_kind=data["target_kind"],
        pattern=pattern,
        notes=data.get("notes", ""),
        added_by=actor,
    )
    scope_rules = [*_scope_rules(engagement), rule]
    commit_hash = _commit_document(
        engagement,
        scope_rules=scope_rules,
        memberships=_memberships(engagement),
        actor=actor,
        message=f"Add scope rule to {engagement.slug}: {rule.rule_type} {rule.pattern}",
    )
    engagement.git_commit_hash = commit_hash
    correlation_id = str(uuid.uuid4())
    summary = f"Added {rule.rule_type} scope rule ({rule.target_kind}: {rule.pattern})."
    rule_snapshot = _rule_snapshot(rule)
    try:
        with transaction.atomic():
            rule.save()
            engagement.save(update_fields=["git_commit_hash"])
            _audit(
                engagement,
                actor,
                EngagementAuditEvent.Action.SCOPE_RULE_ADDED,
                target_type="scope_rule",
                target_id=str(rule.id),
                summary=summary,
                details={**rule_snapshot, "git_commit_hash": commit_hash},
                correlation_id=correlation_id,
            )
            record_event(
                engagement=engagement,
                event_type="scope_rule.added",
                actor=actor,
                payload={
                    **rule_snapshot,
                    "git_commit_hash": commit_hash,
                    "summary": summary,
                },
                correlation_id=correlation_id,
            )
            if engagement.status == Engagement.Status.ACTIVE:
                from apps.agents.autonomy import kickoff_engagement

                kickoff_engagement(engagement=engagement, actor=actor)
    except IntegrityError as exc:
        raise ValidationError({"pattern": "Scope rule already exists."}) from exc
    return rule


def update_scope_rule(*, rule: ScopeRule, actor, changes: dict) -> ScopeRule:
    engagement = rule.engagement
    before = _rule_snapshot(rule)
    updates = {key: value for key, value in changes.items() if key in {
        "rule_type",
        "target_kind",
        "pattern",
        "notes",
    }}
    if not updates:
        return rule

    prospective = ScopeRule(
        id=rule.id,
        engagement=engagement,
        rule_type=updates.get("rule_type", rule.rule_type),
        target_kind=updates.get("target_kind", rule.target_kind),
        pattern=updates.get("pattern", rule.pattern),
        notes=updates.get("notes", rule.notes),
        added_by=rule.added_by,
    )
    prospective.pattern = validate_scope_pattern(prospective.target_kind, prospective.pattern)
    _assert_unique_rule(
        engagement=engagement,
        rule_type=prospective.rule_type,
        target_kind=prospective.target_kind,
        pattern=prospective.pattern,
        exclude_id=rule.id,
    )

    for key in ("rule_type", "target_kind", "pattern", "notes"):
        setattr(rule, key, getattr(prospective, key))

    scope_rules = [
        rule if existing.id == rule.id else existing
        for existing in _scope_rules(engagement)
    ]
    commit_hash = _commit_document(
        engagement,
        scope_rules=scope_rules,
        memberships=_memberships(engagement),
        actor=actor,
        message=f"Update scope rule in {engagement.slug}: {rule.rule_type} {rule.pattern}",
    )
    engagement.git_commit_hash = commit_hash
    correlation_id = str(uuid.uuid4())
    summary = f"Updated scope rule ({rule.target_kind}: {rule.pattern})."
    after_snapshot = _rule_snapshot(rule)
    try:
        with transaction.atomic():
            rule.save()
            engagement.save(update_fields=["git_commit_hash"])
            _audit(
                engagement,
                actor,
                EngagementAuditEvent.Action.SCOPE_RULE_UPDATED,
                target_type="scope_rule",
                target_id=str(rule.id),
                summary=summary,
                details={
                    "before": before,
                    "after": after_snapshot,
                    "git_commit_hash": commit_hash,
                },
                correlation_id=correlation_id,
            )
            record_event(
                engagement=engagement,
                event_type="scope_rule.updated",
                actor=actor,
                payload={
                    "before": before,
                    "after": after_snapshot,
                    "git_commit_hash": commit_hash,
                    "summary": summary,
                },
                correlation_id=correlation_id,
            )
            if engagement.status == Engagement.Status.ACTIVE:
                from apps.agents.autonomy import kickoff_engagement

                kickoff_engagement(engagement=engagement, actor=actor)
    except IntegrityError as exc:
        raise ValidationError({"pattern": "Scope rule already exists."}) from exc
    return rule


def delete_scope_rule(*, rule: ScopeRule, actor) -> None:
    engagement = rule.engagement
    snapshot = _rule_snapshot(rule)
    scope_rules = [
        existing for existing in _scope_rules(engagement) if existing.id != rule.id
    ]
    commit_hash = _commit_document(
        engagement,
        scope_rules=scope_rules,
        memberships=_memberships(engagement),
        actor=actor,
        message=f"Remove scope rule from {engagement.slug}: {rule.rule_type} {rule.pattern}",
    )
    rule_id = rule.id
    engagement.git_commit_hash = commit_hash
    correlation_id = str(uuid.uuid4())
    summary = f"Deleted scope rule ({snapshot['target_kind']}: {snapshot['pattern']})."
    with transaction.atomic():
        rule.delete()
        engagement.save(update_fields=["git_commit_hash"])
        _audit(
            engagement,
            actor,
            EngagementAuditEvent.Action.SCOPE_RULE_DELETED,
            target_type="scope_rule",
            target_id=str(rule_id),
            summary=summary,
            details={**snapshot, "git_commit_hash": commit_hash},
            correlation_id=correlation_id,
        )
        record_event(
            engagement=engagement,
            event_type="scope_rule.deleted",
            actor=actor,
            payload={
                **snapshot,
                "rule_id": str(rule_id),
                "git_commit_hash": commit_hash,
                "summary": summary,
            },
            correlation_id=correlation_id,
        )
