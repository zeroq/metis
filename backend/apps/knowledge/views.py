"""Knowledge proposal and catalog API views."""

from __future__ import annotations

from apps.accounts.permissions import (
    accessible_engagements,
    can_propose_knowledge,
    can_review_knowledge,
)
from django.shortcuts import get_object_or_404
from rest_framework import status, viewsets
from rest_framework.decorators import action
from rest_framework.exceptions import PermissionDenied
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

from . import services
from .serializers import (
    KnowledgeProposalInput,
    KnowledgeProposalSerializer,
    KnowledgeReviewInput,
)


class KnowledgeProposalViewSet(viewsets.GenericViewSet):
    """Engagement-scoped knowledge proposal and review workflow."""

    serializer_class = KnowledgeProposalSerializer
    permission_classes = [IsAuthenticated]
    lookup_field = "pk"

    def initial(self, request, *args, **kwargs):
        super().initial(request, *args, **kwargs)
        self.engagement = get_object_or_404(
            accessible_engagements(request.user),
            slug=self.kwargs["engagement_slug"],
        )

    def get_queryset(self):
        return self.engagement.knowledge_proposals.select_related(
            "submitted_by", "reviewed_by"
        ).order_by("-created_at")

    def list(self, request, *args, **kwargs):
        serializer = KnowledgeProposalSerializer(self.get_queryset(), many=True)
        return Response(serializer.data)

    def retrieve(self, request, *args, **kwargs):
        proposal = self.get_object()
        return Response(KnowledgeProposalSerializer(proposal).data)

    def create(self, request, *args, **kwargs):
        if not can_propose_knowledge(request.user, self.engagement):
            raise PermissionDenied(
                "You do not have permission to propose knowledge for this engagement."
            )
        serializer = KnowledgeProposalInput(data=request.data)
        serializer.is_valid(raise_exception=True)
        data = dict(serializer.validated_data)
        submit = bool(data.pop("submit", True))
        proposal = services.create_proposal(
            engagement=self.engagement,
            actor=request.user,
            proposal_input=data,
            submit=submit,
        )
        return Response(
            KnowledgeProposalSerializer(proposal).data,
            status=status.HTTP_201_CREATED,
        )

    def partial_update(self, request, *args, **kwargs):
        proposal = self.get_object()
        if not can_propose_knowledge(request.user, self.engagement):
            raise PermissionDenied(
                "You do not have permission to edit knowledge proposals for this engagement."
            )
        serializer = KnowledgeProposalInput(data=request.data, partial=True)
        serializer.is_valid(raise_exception=True)
        data = dict(serializer.validated_data)
        data.pop("submit", None)
        proposal = services.update_draft_proposal(
            proposal=proposal, actor=request.user, proposal_input=data
        )
        return Response(KnowledgeProposalSerializer(proposal).data)

    def update(self, request, *args, **kwargs):
        return self.partial_update(request, *args, **kwargs)

    @action(detail=True, methods=["post"], url_path="submit")
    def submit(self, request, *args, **kwargs):
        if not can_propose_knowledge(request.user, self.engagement):
            raise PermissionDenied(
                "You do not have permission to submit knowledge proposals for this engagement."
            )
        proposal = self.get_object()
        proposal = services.submit_proposal(proposal=proposal, actor=request.user)
        return Response(KnowledgeProposalSerializer(proposal).data)

    @action(detail=True, methods=["post"], url_path="review")
    def review(self, request, *args, **kwargs):
        if not can_review_knowledge(request.user, self.engagement):
            raise PermissionDenied(
                "You do not have permission to review knowledge proposals for this engagement."
            )
        proposal = self.get_object()
        serializer = KnowledgeReviewInput(data=request.data)
        serializer.is_valid(raise_exception=True)
        proposal = services.review_proposal(
            proposal=proposal,
            actor=request.user,
            decision=serializer.validated_data["decision"],
            rationale=serializer.validated_data.get("rationale", ""),
        )
        return Response(KnowledgeProposalSerializer(proposal).data)


class KnowledgeCatalogView(APIView):
    """Read-only catalog of published, schema-validated knowledge entries."""

    permission_classes = [IsAuthenticated]

    def get(self, request, *args, **kwargs):
        try:
            entries = services.catalog_entries()
        except Exception:
            # Do not leak internal paths/details from a malformed repository.
            return Response(
                {"detail": "Knowledge catalog is unavailable."},
                status=status.HTTP_503_SERVICE_UNAVAILABLE,
            )
        return Response(entries)
