from apps.accounts.permissions import (
    can_manage_findings,
    can_read_evidence,
    can_review_findings,
)
from apps.engagements.views import EngagementChildMixin
from apps.findings.models import Finding
from django.shortcuts import get_object_or_404
from rest_framework import mixins, status, viewsets
from rest_framework.decorators import action
from rest_framework.exceptions import PermissionDenied, ValidationError
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

from . import services
from .models import TrafficFindingBinding
from .serializers import (
    TrafficBindSerializer,
    TrafficExchangeSerializer,
    TrafficFindingBindingSerializer,
    TrafficUnbindSerializer,
)


class TrafficExchangeViewSet(
    EngagementChildMixin,
    mixins.ListModelMixin,
    mixins.RetrieveModelMixin,
    viewsets.GenericViewSet,
):
    """Read-only captured HTTP exchange browser with finding binding actions."""

    serializer_class = TrafficExchangeSerializer
    permission_classes = [IsAuthenticated]

    def initial(self, request, *args, **kwargs):
        super().initial(request, *args, **kwargs)
        if not can_read_evidence(request.user, self.engagement):
            raise PermissionDenied("You do not have access to this engagement.")

    def _require_binder(self):
        if not (
            can_manage_findings(self.request.user, self.engagement)
            or can_review_findings(self.request.user, self.engagement)
        ):
            raise PermissionDenied(
                "Only engagement leads, operators, and reviewers may bind traffic evidence."
            )

    def get_queryset(self):
        queryset = (
            self.engagement.traffic_exchanges.select_related(
                "request_evidence",
                "response_evidence",
                "target",
                "endpoint",
                "tool_invocation",
            )
            .prefetch_related("bindings__finding", "bindings__bound_by")
            .order_by("-captured_at", "-id")
        )
        params = self.request.query_params
        for param, field in (
            ("method", "method"),
            ("host", "host"),
            ("source", "source"),
            ("task_id", "task_id"),
            ("target_id", "target_id"),
            ("endpoint_id", "endpoint_id"),
            ("tool_invocation", "tool_invocation_id"),
            ("agent_run_id", "agent_run_id"),
        ):
            value = params.get(param)
            if value:
                if param == "method":
                    value = value.upper()
                queryset = queryset.filter(**{field: value})
        status_code = params.get("status_code")
        if status_code:
            try:
                queryset = queryset.filter(status_code=int(status_code))
            except (TypeError, ValueError) as exc:
                raise ValidationError(
                    {"status_code": "Status code filter must be an integer."}
                ) from exc
        finding_id = params.get("finding_id") or params.get("finding")
        if finding_id:
            queryset = queryset.filter(bindings__finding_id=finding_id).distinct()
        search = (params.get("search") or "").strip()
        if search:
            from django.db.models import Q

            queryset = queryset.filter(
                Q(url__icontains=search)
                | Q(host__icontains=search)
                | Q(path__icontains=search)
            )
        captured_after = params.get("captured_after")
        if captured_after:
            queryset = queryset.filter(captured_at__gte=captured_after)
        captured_before = params.get("captured_before")
        if captured_before:
            queryset = queryset.filter(captured_at__lte=captured_before)
        return queryset

    @action(detail=True, methods=["post"])
    def bind(self, request, *args, **kwargs):
        self._require_binder()
        exchange = self.get_object()
        serializer = TrafficBindSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        data = serializer.validated_data
        finding = get_object_or_404(
            Finding, id=data["finding_id"], engagement=self.engagement
        )
        binding = services.bind_finding(
            exchange=exchange,
            finding=finding,
            actor=request.user,
            role=data["role"],
            note=data.get("note", ""),
        )
        binding = TrafficFindingBinding.objects.select_related(
            "finding", "bound_by"
        ).get(pk=binding.pk)
        return Response(
            TrafficFindingBindingSerializer(binding).data,
            status=status.HTTP_200_OK,
        )

    @action(detail=True, methods=["post"])
    def unbind(self, request, *args, **kwargs):
        self._require_binder()
        exchange = self.get_object()
        serializer = TrafficUnbindSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        finding = get_object_or_404(
            Finding, id=serializer.validated_data["finding_id"], engagement=self.engagement
        )
        removed = services.unbind_finding(
            exchange=exchange, finding=finding, actor=request.user
        )
        if not removed:
            return Response(
                {"detail": "Binding not found."}, status=status.HTTP_404_NOT_FOUND
            )
        return Response(status=status.HTTP_204_NO_CONTENT)
