"""Engagement-level authorization helpers.

The backend is authoritative (AGENTS.md §3.1, §5.1, §8.4). These checks are
used by every engagement-scoped API view and service mutation.
"""

from rest_framework.permissions import SAFE_METHODS, BasePermission


def is_staff(user) -> bool:
    return bool(
        user
        and user.is_authenticated
        and (user.is_staff or user.is_superuser)
    )


def get_membership(user, engagement):
    if not user or not user.is_authenticated:
        return None
    return engagement.memberships.filter(user=user).first()


def has_engagement_access(user, engagement) -> bool:
    """Whether the user may view the engagement and its records."""
    if not user or not user.is_authenticated:
        return False
    if is_staff(user) or engagement.created_by_id == user.id:
        return True
    return engagement.memberships.filter(user=user).exists()


def can_manage_engagement(user, engagement) -> bool:
    """Whether the user may mutate engagement metadata, status, and scope."""
    if not user or not user.is_authenticated:
        return False
    if is_staff(user) or engagement.created_by_id == user.id:
        return True
    membership = get_membership(user, engagement)
    return membership is not None and membership.role == "LEAD"


def can_contribute_evidence(user, engagement) -> bool:
    """Operators and leads may capture evidence; all members may read it."""
    if not user or not user.is_authenticated:
        return False
    if is_staff(user) or engagement.created_by_id == user.id:
        return True
    membership = get_membership(user, engagement)
    return membership is not None and membership.role in ("LEAD", "OPERATOR")


class EngagementObjectPermission(BasePermission):
    """Safe methods require membership; mutations require lead/creator/staff."""

    def has_object_permission(self, request, view, obj):
        if request.method in SAFE_METHODS:
            return has_engagement_access(request.user, obj)
        return can_manage_engagement(request.user, obj)


class EngagementScopedPermission(BasePermission):
    """Permission for objects (e.g. scope rules) that belong to an engagement."""

    def has_object_permission(self, request, view, obj):
        engagement = getattr(obj, "engagement", None)
        if engagement is None:
            engagement = getattr(view, "engagement", None)
        if engagement is None:
            return False
        if request.method in SAFE_METHODS:
            return has_engagement_access(request.user, engagement)
        return can_manage_engagement(request.user, engagement)
