"""WebSocket consumers for authorized engagement collaboration updates."""

from apps.accounts.permissions import accessible_engagements, has_engagement_access
from asgiref.sync import sync_to_async
from channels.generic.websocket import AsyncJsonWebsocketConsumer

from .services import group_name_for_engagement


class EngagementConsumer(AsyncJsonWebsocketConsumer):
    """Session-authenticated WebSocket consumer scoped to one engagement."""

    async def connect(self):
        self.group_name = None
        self.engagement_id = None
        self.engagement_slug = None
        user = self.scope.get("user")
        slug = self.scope.get("url_route", {}).get("kwargs", {}).get("slug", "")

        authenticated = await sync_to_async(self._is_authenticated)(user)
        if not authenticated:
            await self.close(code=4401)
            return

        engagement = await sync_to_async(self._resolve_engagement)(user, slug)
        if engagement is None:
            await self.close(code=4404)
            return

        self.engagement_id = engagement.id
        self.engagement_slug = engagement.slug
        self.group_name = group_name_for_engagement(engagement.id)
        await self.channel_layer.group_add(self.group_name, self.channel_name)
        await self.accept()
        await self.send_json(
            {
                "type": "connection.ready",
                "engagement": self.engagement_slug,
            }
        )

    async def disconnect(self, close_code):
        if getattr(self, "group_name", None):
            await self.channel_layer.group_discard(
                self.group_name, self.channel_name
            )

    async def receive_json(self, content, **kwargs):
        if not isinstance(content, dict):
            await self.send_json(
                {"type": "error", "detail": "Message must be a JSON object."}
            )
            return
        if content.get("type") == "ping":
            await self.send_json({"type": "pong"})
            return
        await self.send_json(
            {"type": "error", "detail": "Unsupported message type."}
        )

    async def collaboration_event(self, message):
        await self.send_json(
            {
                "type": "event",
                "event": message.get("event", {}),
            }
        )

    @staticmethod
    def _is_authenticated(user) -> bool:
        return bool(
            user
            and getattr(user, "is_authenticated", False)
            and getattr(user, "is_active", True)
        )

    @staticmethod
    def _resolve_engagement(user, slug):
        engagement = (
            accessible_engagements(user).filter(slug=slug).first()
        )
        if engagement is None:
            return None
        if not has_engagement_access(user, engagement):
            return None
        return engagement
