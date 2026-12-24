"""Knowledge proposal, review, lifecycle, and catalog API views."""

from __future__ import annotations

from apps.accounts.permissions import (
    accessible_engagements,
    can_propose_knowledge,
    can_review_knowledge,
)
from django.shortcuts import get_object_or_404
from rest_framework import status, viewsets
from rest_framework.decorators import action
from rest_framework.exceptions import PermissionDenied, ValidationError
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

from . import services
from .models import KnowledgeProposal
from .serializers import (
    KnowledgeAssignInput,
    KnowledgeProposalInput,
    KnowledgeProposalSerializer,
    KnowledgeRetireInput,
    KnowledgeRevalidateInput,
    KnowledgeRevalidationDueInput,
    KnowledgeReviewerSerializer,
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
        queryset = self.engagement.knowledge_proposals.select_related(
            "submitted_by",
            "reviewed_by",
            "owner",
            "assigned_reviewer",
            "supersedes",
            "superseded_by",
        ).order_by("-created_at")
        params = self.request.query_params
        if params.get("status"):
            queryset = queryset.filter(status=params["status"])
        if params.get("category"):
            queryset = queryset.filter(category=params["category"])
        if params.get("entry_id"):
            queryset = queryset.filter(entry_id=params["entry_id"])
        if params.get("q"):
            query = params["q"].strip()
            if query:
                from django.db.models import Q

                queryset = queryset.filter(
                    Q(title__icontains=query)
                    | Q(entry_id__icontains=query)
                    | Q(summary__icontains=query)
                    | Q(content__icontains=query)
                )
        if params.get("assigned_to") == "me":
            queryset = queryset.filter(assigned_reviewer=self.request.user)
        elif params.get("assigned_reviewer"):
            queryset = queryset.filter(
                assigned_reviewer__username=params["assigned_reviewer"]
            )
        return queryset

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

    @action(detail=False, methods=["get"], url_path="reviewers")
    def reviewers(self, request, *args, **kwargs):
        reviewers = services.list_knowledge_reviewers(self.engagement)
        return Response(KnowledgeReviewerSerializer(reviewers, many=True).data)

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

    @action(detail=True, methods=["get"], url_path="diff")
    def diff(self, request, *args, **kwargs):
        proposal = self.get_object()
        return Response(services.proposal_diff(proposal))

    @action(detail=True, methods=["post"], url_path="assign")
    def assign(self, request, *args, **kwargs):
        if not can_review_knowledge(request.user, self.engagement):
            raise PermissionDenied(
                "You do not have permission to assign knowledge proposal ownership."
            )
        proposal = self.get_object()
        serializer = KnowledgeAssignInput(data=request.data)
        serializer.is_valid(raise_exception=True)
        validated = serializer.validated_data
        kwargs_update = {}
        if "assigned_reviewer" in validated:
            kwargs_update["assigned_reviewer"] = validated["assigned_reviewer"]
        if "owner" in validated:
            kwargs_update["owner"] = validated["owner"]
        if not kwargs_update:
            raise ValidationError(
                {"detail": "Provide assigned_reviewer and/or owner."}
            )
        proposal = services.assign_proposal(
            proposal=proposal,
            actor=request.user,
            rationale=validated.get("rationale", ""),
            **kwargs_update,
        )
        return Response(KnowledgeProposalSerializer(proposal).data)

    @action(detail=True, methods=["post"], url_path="retire")
    def retire(self, request, *args, **kwargs):
        if not can_review_knowledge(request.user, self.engagement):
            raise PermissionDenied(
                "You do not have permission to retire knowledge entries."
            )
        proposal = self.get_object()
        serializer = KnowledgeRetireInput(data=request.data)
        serializer.is_valid(raise_exception=True)
        proposal = services.retire_proposal(
            proposal=proposal,
            actor=request.user,
            rationale=serializer.validated_data["rationale"],
        )
        return Response(KnowledgeProposalSerializer(proposal).data)

    @action(detail=True, methods=["post"], url_path="revalidate")
    def revalidate(self, request, *args, **kwargs):
        if not can_review_knowledge(request.user, self.engagement):
            raise PermissionDenied(
                "You do not have permission to revalidate knowledge entries."
            )
        proposal = self.get_object()
        serializer = KnowledgeRevalidateInput(data=request.data)
        serializer.is_valid(raise_exception=True)
        proposal = services.revalidate_proposal(
            proposal=proposal,
            actor=request.user,
            rationale=serializer.validated_data.get("rationale", ""),
            revalidation_interval_days=serializer.validated_data.get(
                "revalidation_interval_days"
            ),
        )
        return Response(KnowledgeProposalSerializer(proposal).data)

    @action(detail=True, methods=["post"], url_path="revalidation-due")
    def revalidation_due(self, request, *args, **kwargs):
        if not can_review_knowledge(request.user, self.engagement):
            raise PermissionDenied(
                "You do not have permission to flag knowledge entries for revalidation."
            )
        proposal = self.get_object()
        serializer = KnowledgeRevalidationDueInput(data=request.data)
        serializer.is_valid(raise_exception=True)
        proposal = services.flag_revalidation_due(
            proposal=proposal,
            actor=request.user,
            rationale=serializer.validated_data.get("rationale", ""),
        )
        return Response(KnowledgeProposalSerializer(proposal).data)


class KnowledgeCatalogView(APIView):
    """Searchable catalog of published knowledge and lifecycle history."""

    permission_classes = [IsAuthenticated]

    def get(self, request, *args, **kwargs):
        lifecycle = (request.query_params.get("lifecycle") or "active").strip().lower()
        if lifecycle not in services.CATALOG_LIFECYCLES:
            return Response(
                {
                    "detail": (
                        "Unsupported lifecycle. Use one of: "
                        + ", ".join(services.CATALOG_LIFECYCLES)
                        + "."
                    )
                },
                status=status.HTTP_400_BAD_REQUEST,
            )
        category = (request.query_params.get("category") or "").strip()
        if category and category not in KnowledgeProposal.Category.values:
            return Response(
                {"detail": "Unsupported knowledge category."},
                status=status.HTTP_400_BAD_REQUEST,
            )
        try:
            entries = services.catalog_entries(
                query=request.query_params.get("q", ""),
                category=category,
                tag=request.query_params.get("tag", ""),
                lifecycle=lifecycle,
                user=request.user,
            )
        except Exception:  # noqa: BLE001 - do not leak repository details
            # Do not leak internal paths/details from a malformed repository.
            return Response(
                {"detail": "Knowledge catalog is unavailable."},
                status=status.HTTP_503_SERVICE_UNAVAILABLE,
            )
        return Response(entries)
