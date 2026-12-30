"""Engagement-level authorization service.

The backend is authoritative (AGENTS.md §3.1, §5.1, §8.4). Every engagement-
scoped API and future WebSocket path must resolve capabilities through this
module rather than trusting UI state or model output.
"""

from django.db.models import Q
from rest_framework.permissions import SAFE_METHODS, BasePermission


class EngagementRole:
    LEAD = "LEAD"
    OPERATOR = "OPERATOR"
    REVIEWER = "REVIEWER"
    OBSERVER = "OBSERVER"


class Capability:
    VIEW_ENGAGEMENT = "engagement.view"
    MANAGE_ENGAGEMENT = "engagement.manage"
    DELETE_ENGAGEMENT = "engagement.delete"
    MANAGE_SCOPE = "scope.manage"
    READ_AUDIT = "audit.read"
    READ_EVIDENCE = "evidence.read"
    CAPTURE_EVIDENCE = "evidence.capture"
    MANAGE_TASKS = "tasks.manage"
    MANAGE_TARGETS = "targets.manage"
    MANAGE_FINDINGS = "findings.manage"
    REVIEW_FINDINGS = "findings.review"
    APPROVE_ACTIONS = "approvals.decide"
    GENERATE_REPORTS = "reports.generate"
    REVIEW_REPORTS = "reports.review"
    RELEASE_REPORTS = "reports.release"
    PROPOSE_KNOWLEDGE = "knowledge.propose"
    REVIEW_KNOWLEDGE = "knowledge.review"


ROLE_CAPABILITIES: dict[str, frozenset[str]] = {
    EngagementRole.LEAD: frozenset(
        {
            Capability.VIEW_ENGAGEMENT,
            Capability.MANAGE_ENGAGEMENT,
            Capability.DELETE_ENGAGEMENT,
            Capability.MANAGE_SCOPE,
            Capability.READ_AUDIT,
            Capability.READ_EVIDENCE,
            Capability.CAPTURE_EVIDENCE,
            Capability.MANAGE_TASKS,
            Capability.MANAGE_TARGETS,
            Capability.MANAGE_FINDINGS,
            Capability.REVIEW_FINDINGS,
            Capability.APPROVE_ACTIONS,
            Capability.GENERATE_REPORTS,
            Capability.REVIEW_REPORTS,
            Capability.RELEASE_REPORTS,
            Capability.PROPOSE_KNOWLEDGE,
            Capability.REVIEW_KNOWLEDGE,
        }
    ),
    EngagementRole.OPERATOR: frozenset(
        {
            Capability.VIEW_ENGAGEMENT,
            Capability.READ_AUDIT,
            Capability.READ_EVIDENCE,
            Capability.CAPTURE_EVIDENCE,
            Capability.MANAGE_TASKS,
            Capability.MANAGE_TARGETS,
            Capability.MANAGE_FINDINGS,
            Capability.GENERATE_REPORTS,
            Capability.PROPOSE_KNOWLEDGE,
        }
    ),
    EngagementRole.REVIEWER: frozenset(
        {
            Capability.VIEW_ENGAGEMENT,
            Capability.READ_AUDIT,
            Capability.READ_EVIDENCE,
            Capability.REVIEW_FINDINGS,
            Capability.REVIEW_REPORTS,
            Capability.RELEASE_REPORTS,
            Capability.PROPOSE_KNOWLEDGE,
            Capability.REVIEW_KNOWLEDGE,
        }
    ),
    EngagementRole.OBSERVER: frozenset(
        {
            Capability.VIEW_ENGAGEMENT,
            Capability.READ_AUDIT,
            Capability.READ_EVIDENCE,
        }
    ),
}

ALL_CAPABILITIES = frozenset().union(*ROLE_CAPABILITIES.values())


def _is_active_authenticated(user) -> bool:
    return bool(
        user
        and getattr(user, "is_authenticated", False)
        and getattr(user, "is_active", True)
    )


def is_staff(user) -> bool:
    return _is_active_authenticated(user) and bool(
        getattr(user, "is_staff", False) or getattr(user, "is_superuser", False)
    )


def can_manage_global_provider_defaults(user) -> bool:
    """Whether the user may change platform-wide model provider defaults."""
    return is_staff(user)


def get_membership(user, engagement):
    """Return the user's membership for an engagement, if any."""
    if not _is_active_authenticated(user):
        return None
    return engagement.memberships.filter(user=user).first()


def get_engagement_capabilities(user, engagement) -> frozenset[str]:
    """Resolve all capabilities for a user on a specific engagement."""
    if not _is_active_authenticated(user):
        return frozenset()
    if is_staff(user) or engagement.created_by_id == user.id:
        return ALL_CAPABILITIES
    membership = get_membership(user, engagement)
    if membership is None:
        return frozenset()
    return ROLE_CAPABILITIES.get(membership.role, frozenset())


def has_engagement_capability(user, engagement, capability: str) -> bool:
    return capability in get_engagement_capabilities(user, engagement)


def accessible_engagements(user):
    """Engagements visible to the user; safe for list/scoped lookups."""
    from apps.engagements.models import Engagement

    if not _is_active_authenticated(user):
        return Engagement.objects.none()
    if is_staff(user):
        return Engagement.objects.all()
    return Engagement.objects.filter(
        Q(created_by=user) | Q(memberships__user=user)
    ).distinct()


def has_engagement_access(user, engagement) -> bool:
    """Whether the user may view the engagement and its records."""
    return has_engagement_capability(user, engagement, Capability.VIEW_ENGAGEMENT)


def can_manage_engagement(user, engagement) -> bool:
    """Whether the user may mutate engagement metadata, status, and memberships."""
    return has_engagement_capability(user, engagement, Capability.MANAGE_ENGAGEMENT)


def can_delete_engagement(user, engagement) -> bool:
    """Whether the user may permanently delete an engagement.

    Limited to engagement leads, the creator, and staff. This is distinct from
    routine management because deletion removes all findings, evidence, and
    versioned artifacts.
    """
    return has_engagement_capability(user, engagement, Capability.DELETE_ENGAGEMENT)


def can_manage_scope(user, engagement) -> bool:
    """Whether the user may mutate engagement scope rules."""
    return has_engagement_capability(user, engagement, Capability.MANAGE_SCOPE)


def can_read_audit(user, engagement) -> bool:
    """Whether the user may read the engagement audit trail."""
    return has_engagement_capability(user, engagement, Capability.READ_AUDIT)


def can_read_evidence(user, engagement) -> bool:
    """Whether the user may list/read evidence metadata and verified content."""
    return has_engagement_capability(user, engagement, Capability.READ_EVIDENCE)


def can_contribute_evidence(user, engagement) -> bool:
    """Operators and leads may capture evidence; all members may read it."""
    return has_engagement_capability(user, engagement, Capability.CAPTURE_EVIDENCE)


def can_review_findings(user, engagement) -> bool:
    """Whether the user may validate/review findings (future workflow)."""
    return has_engagement_capability(user, engagement, Capability.REVIEW_FINDINGS)


def can_manage_tasks(user, engagement) -> bool:
    """Whether the user may create tasks and change task state."""
    return has_engagement_capability(user, engagement, Capability.MANAGE_TASKS)


def can_manage_targets(user, engagement) -> bool:
    """Whether the user may discover or update targets and endpoints."""
    return has_engagement_capability(user, engagement, Capability.MANAGE_TARGETS)


def can_manage_findings(user, engagement) -> bool:
    """Whether the user may create or edit candidate findings."""
    return has_engagement_capability(user, engagement, Capability.MANAGE_FINDINGS)


def can_approve_actions(user, engagement) -> bool:
    """Whether the user may decide action-bound approval requests."""
    return has_engagement_capability(user, engagement, Capability.APPROVE_ACTIONS)


def can_generate_reports(user, engagement) -> bool:
    """Whether the user may generate and export engagement reports."""
    return has_engagement_capability(user, engagement, Capability.GENERATE_REPORTS)


def can_review_reports(user, engagement) -> bool:
    """Whether the user may review report snapshots before release."""
    return has_engagement_capability(user, engagement, Capability.REVIEW_REPORTS)


def can_release_reports(user, engagement) -> bool:
    """Whether the user may explicitly release an approved report."""
    return has_engagement_capability(user, engagement, Capability.RELEASE_REPORTS)


def can_propose_knowledge(user, engagement) -> bool:
    """Whether the user may submit knowledge proposals and lessons learned."""
    return has_engagement_capability(user, engagement, Capability.PROPOSE_KNOWLEDGE)


def can_review_knowledge(user, engagement) -> bool:
    """Whether the user may review and publish knowledge proposals."""
    return has_engagement_capability(user, engagement, Capability.REVIEW_KNOWLEDGE)


class EngagementObjectPermission(BasePermission):
    """Safe methods require view access; mutations require management access."""

    safe_capability = Capability.VIEW_ENGAGEMENT
    unsafe_capability = Capability.MANAGE_ENGAGEMENT

    def has_object_permission(self, request, view, obj):
        capability = (
            self.safe_capability
            if request.method in SAFE_METHODS
            else self.unsafe_capability
        )
        return has_engagement_capability(request.user, obj, capability)


class EngagementScopedPermission(BasePermission):
    """Permission for objects (e.g. scope rules) that belong to an engagement."""

    safe_capability = Capability.VIEW_ENGAGEMENT
    unsafe_capability = Capability.MANAGE_SCOPE

    def has_object_permission(self, request, view, obj):
        engagement = getattr(obj, "engagement", None)
        if engagement is None:
            engagement = getattr(view, "engagement", None)
        if engagement is None:
            return False
        capability = (
            self.safe_capability
            if request.method in SAFE_METHODS
            else self.unsafe_capability
        )
        return has_engagement_capability(request.user, engagement, capability)
