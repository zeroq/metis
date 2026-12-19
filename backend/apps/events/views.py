import uuid

from apps.accounts.permissions import has_engagement_access
from apps.engagements.views import EngagementChildMixin
from django.db.models import Q
from django.shortcuts import get_object_or_404
from rest_framework import viewsets
from rest_framework.exceptions import PermissionDenied, ValidationError
from rest_framework.permissions import IsAuthenticated

from .serializers import EventSerializer


class EventViewSet(EngagementChildMixin, viewsets.ReadOnlyModelViewSet):
    """Persisted event recovery API for activity stream and reconnect catch-up."""

    serializer_class = EventSerializer
    permission_classes = [IsAuthenticated]

    def initial(self, request, *args, **kwargs):
        super().initial(request, *args, **kwargs)
        if not has_engagement_access(request.user, self.engagement):
            raise PermissionDenied("You do not have access to this engagement.")

    def get_queryset(self):
        queryset = self.engagement.events.select_related("actor")
        after = self.request.query_params.get("after")
        if not after:
            return queryset.order_by("-created_at", "-id")

        try:
            cursor_id = uuid.UUID(after)
        except (ValueError, TypeError, AttributeError) as exc:
            raise ValidationError({"after": "Must be a valid event id."}) from exc

        cursor = get_object_or_404(self.engagement.events, id=cursor_id)
        return queryset.filter(
            Q(created_at__gt=cursor.created_at)
            | Q(created_at=cursor.created_at, id__gt=cursor.id)
        ).order_by("created_at", "id")
