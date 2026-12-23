"""Structured agent message routing and dispatch (#30).

Routing decisions are durable ``MessageRoute`` rows with dedupe constraints;
routing is idempotent and recorded as orchestration decisions and events so
reconnects and replays cannot lose or duplicate handoffs.
"""

from __future__ import annotations

import uuid

from apps.events.sanitize import sanitize_data, sanitize_text
from apps.events.services import record_event
from apps.tasks.models import Task
from django.db import transaction
from django.utils import timezone

from .models import AgentMessage, MessageRoute, OrchestrationDecision

ROLE_TO_AGENT = {
    "recon": "recon-agent",
    "web-testing": "web-testing-agent",
    "web": "web-testing-agent",
    "api-testing": "api-testing-agent",
    "api": "api-testing-agent",
    "validation": "validation-agent",
    "reviewer": "reviewer-agent",
    "report-writer": "report-writer-agent",
    "reporting": "report-writer-agent",
}
AGENT_TO_ROLE = {agent: role for role, agent in ROLE_TO_AGENT.items() if role not in ("web", "api", "reporting")}


def _normalize_target(value: str) -> tuple[str, str]:
    """Return (kind_hint, canonical) for a role/agent reference."""
    token = (value or "").strip().lower()
    if token.startswith("@"):
        token = token[1:]
    if not token:
        return "unknown", ""
    if token in ROLE_TO_AGENT:
        return "role", token
    if token in AGENT_TO_ROLE:
        return "agent", token
    if token in ("human", "operator", "lead", "human-operators"):
        return "human", token
    return "agent", token


def should_route_message(message: AgentMessage) -> bool:
    if message.recipient_type in (
        AgentMessage.RecipientType.AGENT,
        AgentMessage.RecipientType.ROLE,
        AgentMessage.RecipientType.HUMAN,
    ):
        return True
    if message.mentions:
        return True
    if message.thread_id and message.recipient_type == AgentMessage.RecipientType.BROADCAST:
        # Thread replies stay attached to their thread for agents.
        return True
    payload = message.payload if isinstance(message.payload, dict) else {}
    if message.message_type == AgentMessage.MessageType.TASK_ASSIGNMENT:
        return bool(payload.get("assigned_agent") or payload.get("recipient_role") or payload.get("task_id"))
    return False


def _find_task_for_recipient(engagement, message: AgentMessage, *, agent_id: str = "", recipient: str = ""):
    payload = message.payload if isinstance(message.payload, dict) else {}
    payload_task_id = payload.get("task_id")
    candidates = Task.objects.filter(engagement=engagement)
    if payload_task_id:
        try:
            uuid_obj = uuid.UUID(str(payload_task_id))
        except (ValueError, TypeError, AttributeError):
            uuid_obj = None
        if uuid_obj is not None:
            task = candidates.filter(pk=uuid_obj).first()
            if task is not None:
                return task
    if message.task_id:
        return message.task
    names = [name for name in (agent_id, recipient) if name]
    if not names:
        return None
    return (
        candidates.filter(assigned_agent__in=names)
        .exclude(
            status__in=(
                Task.Status.COMPLETED,
                Task.Status.FAILED,
                Task.Status.CANCELLED,
            )
        )
        .order_by("-created_at", "-id")
        .first()
    )


def _build_route_specs(message: AgentMessage) -> list[dict]:
    specs: list[dict] = []
    payload = message.payload if isinstance(message.payload, dict) else {}

    def add(kind: str, recipient: str, reason: str, *, agent_id: str = ""):
        if not recipient:
            return
        for existing in specs:
            if existing["recipient_type"] == kind and existing["recipient"] == recipient:
                return
        specs.append(
            {
                "recipient_type": kind,
                "recipient": recipient[:160],
                "reason": reason[:200],
                "agent_id": agent_id,
            }
        )

    if message.recipient_type == AgentMessage.RecipientType.AGENT:
        target = message.recipient
        kind, canonical = _normalize_target(target)
        agent_id = ROLE_TO_AGENT.get(canonical, canonical) if kind == "role" else target
        add("AGENT", agent_id, "explicit recipient")
    elif message.recipient_type == AgentMessage.RecipientType.ROLE:
        raw_role = message.recipient_role or message.recipient
        kind, canonical = _normalize_target(raw_role)
        role = AGENT_TO_ROLE.get(canonical, canonical) if kind == "agent" else canonical
        agent_id = ROLE_TO_AGENT.get(role, canonical)
        add("ROLE", role, "recipient role", agent_id=agent_id)
    elif message.recipient_type == AgentMessage.RecipientType.HUMAN:
        add("HUMAN", message.recipient or "human-operators", "human recipient")

    # Structured TASK_ASSIGNMENT payloads may name the specialist directly.
    if message.message_type == AgentMessage.MessageType.TASK_ASSIGNMENT:
        assigned = payload.get("assigned_agent") or payload.get("agent_id")
        if isinstance(assigned, str) and assigned.strip() and not specs:
            kind, canonical = _normalize_target(assigned)
            agent_id = ROLE_TO_AGENT.get(canonical, canonical) if kind == "role" else assigned.strip()
            add("AGENT", agent_id, "task assignment payload")

    for mention in message.mentions or []:
        kind, canonical = _normalize_target(str(mention))
        if kind == "human":
            add("HUMAN", canonical, "mention")
        elif kind == "role":
            agent_id = ROLE_TO_AGENT.get(canonical, canonical)
            add("AGENT", agent_id, "mention", agent_id=agent_id)
        elif canonical:
            agent_id = ROLE_TO_AGENT.get(canonical, canonical)
            add("AGENT", agent_id, "mention", agent_id=agent_id)

    if message.thread_id and not specs and message.recipient_type == AgentMessage.RecipientType.BROADCAST:
        add("THREAD", message.thread_id, "thread reply")

    return specs


def route_message(*, message: AgentMessage) -> list[MessageRoute]:
    """Create/dedupe durable routes for a structured message and dispatch them."""
    engagement = message.engagement
    specs = _build_route_specs(message)
    if not specs:
        return []
    created_any = False
    routes: list[MessageRoute] = []
    now = timezone.now()
    with transaction.atomic():
        for spec in specs:
            status = MessageRoute.Status.DISPATCHED
            task = None
            if spec["recipient_type"] in ("AGENT", "ROLE"):
                task = _find_task_for_recipient(
                    engagement,
                    message,
                    agent_id=spec.get("agent_id") or spec["recipient"],
                    recipient=spec["recipient"],
                )
                if task is None and spec["recipient_type"] == "ROLE":
                    # Role route may still be valid even if no task is queued yet.
                    pass
            route, created = MessageRoute.objects.get_or_create(
                message=message,
                recipient_type=spec["recipient_type"],
                recipient=spec["recipient"],
                defaults={
                    "engagement": engagement,
                    "status": status,
                    "reason": spec["reason"],
                    "task": task,
                    "dispatched_at": now,
                },
            )
            if created:
                created_any = True
            elif route.status != status and route.status == MessageRoute.Status.PENDING:
                route.status = status
                route.dispatched_at = now
                route.task = route.task or task
                route.save(update_fields=["status", "dispatched_at", "task"])
            routes.append(route)

        detail_routes = [
            {
                "route_id": str(route.id),
                "recipient_type": route.recipient_type,
                "recipient": route.recipient,
                "status": route.status,
                "task_id": str(route.task_id) if route.task_id else None,
                "reason": route.reason,
            }
            for route in routes
        ]
        decision, created = OrchestrationDecision.objects.get_or_create(
            idempotency_key=f"message-route:{message.id}"[:200],
            defaults={
                "engagement": engagement,
                "action": OrchestrationDecision.Action.MESSAGE_ROUTED,
                "rationale": (
                    f"Routed {message.message_type} from {message.sender_name or 'system'} "
                    f"to {len(routes)} recipient(s)."
                ),
                "details": sanitize_data(
                    {
                        "message_id": str(message.id),
                        "message_type": message.message_type,
                        "thread_id": message.thread_id,
                        "parent_message_id": (
                            str(message.parent_message_id)
                            if message.parent_message_id
                            else None
                        ),
                        "routes": detail_routes,
                    }
                ),
                "task": message.task,
            },
        )
        if created or created_any:
            record_event(
                engagement=engagement,
                event_type="agent.message_routed",
                payload={
                    "message_id": str(message.id),
                    "message_type": message.message_type,
                    "sender": message.sender_name,
                    "thread_id": message.thread_id,
                    "routes": detail_routes,
                    "decision_id": str(decision.id),
                    "summary": (
                        f"Routed {message.message_type} to "
                        + ", ".join(
                            f"{route.recipient_type}:{route.recipient}"
                            for route in routes
                        )
                    ),
                },
                correlation_id=message.correlation_id or None,
                task_id=message.task_id,
                finding_id=message.finding_id,
                agent_run_id=message.agent_run_id,
            )
    return routes


def process_message_routes(*, engagement, limit: int = 100) -> dict:
    """Route any unrouted messages (recovery sweep for durable replay)."""
    messages = list(
        AgentMessage.objects.filter(engagement=engagement)
        .exclude(routes__isnull=False)
        .order_by("created_at", "id")[:limit]
    )
    routed = 0
    skipped = 0
    for message in messages:
        if not should_route_message(message):
            skipped += 1
            continue
        routes = route_message(message=message)
        if routes:
            routed += 1
        else:
            skipped += 1
    return {"routed": routed, "skipped": skipped}
