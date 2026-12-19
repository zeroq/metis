"""Event recording, outbox dispatch, and serialization services."""

import uuid
from datetime import datetime

from asgiref.sync import async_to_sync
from channels.layers import get_channel_layer
from django.utils import timezone as django_timezone

from .models import Event
from .sanitize import sanitize_data


def group_name_for_engagement(engagement_id) -> str:
    return f"engagement_{engagement_id}"


def record_event(
    *,
    engagement,
    event_type: str,
    actor=None,
    payload: dict | None = None,
    schema_version: int = 1,
    correlation_id: str | None = None,
    task_id=None,
    finding_id=None,
    agent_run_id=None,
) -> Event:
    """Persist a versioned event/outbox row.

    Callers must invoke this inside the same ``transaction.atomic()`` block as
    the state change so an event cannot survive a rolled-back mutation.
    """
    clean_payload = sanitize_data(payload or {})
    if not isinstance(clean_payload, dict):
        clean_payload = {"value": clean_payload}
    actual_actor = actor if getattr(actor, "is_authenticated", False) else None
    return Event.objects.create(
        engagement=engagement,
        event_type=event_type,
        schema_version=schema_version,
        actor=actual_actor,
        payload=clean_payload,
        correlation_id=(correlation_id or str(uuid.uuid4()))[:64],
        task_id=task_id,
        finding_id=finding_id,
        agent_run_id=agent_run_id,
    )


def event_to_dict(event: Event) -> dict:
    return {
        "id": str(event.id),
        "event_type": event.event_type,
        "schema_version": event.schema_version,
        "actor": event.actor.get_username() if event.actor_id else None,
        "payload": event.payload,
        "correlation_id": event.correlation_id or None,
        "task_id": str(event.task_id) if event.task_id else None,
        "finding_id": str(event.finding_id) if event.finding_id else None,
        "agent_run_id": str(event.agent_run_id) if event.agent_run_id else None,
        "created_at": event.created_at.isoformat(),
    }


def dispatch_pending_events(
    *,
    channel_layer=None,
    limit: int = 100,
    now: datetime | None = None,
) -> dict:
    """Publish undispatched outbox events to the Channels layer.

    Each row is marked dispatched only after ``group_send`` succeeds. Failed
    rows remain pending with an incremented attempt counter and error message
    so a later dispatcher cycle can retry them.
    """
    layer = channel_layer or get_channel_layer()
    dispatched = 0
    failed = 0
    attempted = 0
    if layer is None:
        return {
            "attempted": 0,
            "dispatched": 0,
            "failed": 0,
            "error": "No channel layer is configured.",
        }

    pending = list(
        Event.objects.filter(dispatched_at__isnull=True)
        .select_related("engagement", "actor")
        .order_by("created_at", "id")[:limit]
    )
    stamp = now or django_timezone.now()
    for event in pending:
        attempted += 1
        event.dispatch_attempts += 1
        try:
            async_to_sync(layer.group_send)(
                group_name_for_engagement(event.engagement_id),
                {
                    "type": "collaboration.event",
                    "event": event_to_dict(event),
                },
            )
        except Exception as exc:  # noqa: BLE001 - isolate per-event delivery failures
            event.last_dispatch_error = str(exc)[:500]
            event.save(
                update_fields=["dispatch_attempts", "last_dispatch_error"]
            )
            failed += 1
            continue
        event.dispatched_at = stamp
        event.last_dispatch_error = ""
        event.save(
            update_fields=[
                "dispatch_attempts",
                "dispatched_at",
                "last_dispatch_error",
            ]
        )
        dispatched += 1
    return {
        "attempted": attempted,
        "dispatched": dispatched,
        "failed": failed,
        "error": "",
    }
