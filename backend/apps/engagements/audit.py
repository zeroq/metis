"""Audit trail recording helpers (AGENTS.md §7.2, §9)."""

from apps.events.sanitize import sanitize_data, sanitize_text

from .models import EngagementAuditEvent


def record_audit_event(
    *,
    engagement,
    actor,
    action: str,
    target_type: str,
    target_id: str,
    summary: str,
    details: dict | None = None,
    rationale: str = "",
    correlation_id: str | None = None,
) -> EngagementAuditEvent:
    """Persist a sanitized audit row; call inside the state-change transaction."""
    return EngagementAuditEvent.objects.create(
        engagement=engagement,
        actor=actor if getattr(actor, "is_authenticated", False) else None,
        action=action,
        target_type=target_type,
        target_id=str(target_id),
        summary=sanitize_text(summary, max_length=500),
        details=sanitize_data(details or {}),
        rationale=sanitize_text(rationale, max_length=2000),
        correlation_id=(correlation_id or None),
    )
