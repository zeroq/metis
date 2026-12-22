from apps.agents.views import AgentMessageViewSet, OrchestrationDecisionViewSet
from apps.approvals.views import ApprovalRequestViewSet
from apps.engagements.views import (
    AuditEventViewSet,
    EngagementViewSet,
    ScopeRuleViewSet,
)
from apps.events.views import EventViewSet
from apps.evidence.views import EvidenceViewSet
from apps.findings.views import FindingViewSet
from apps.knowledge.views import KnowledgeCatalogView, KnowledgeProposalViewSet
from apps.operations.health import live_health_view, ready_health_view
from apps.reports.views import ReportViewSet
from apps.targets.views import EndpointViewSet, TargetViewSet
from apps.tasks.views import TaskViewSet
from django.contrib import admin
from django.urls import include, path
from rest_framework.routers import DefaultRouter

router = DefaultRouter()
router.register("engagements", EngagementViewSet, basename="engagement")

scope_list = ScopeRuleViewSet.as_view({"get": "list", "post": "create"})
scope_detail = ScopeRuleViewSet.as_view(
    {"get": "retrieve", "put": "update", "patch": "partial_update", "delete": "destroy"}
)
audit_list = AuditEventViewSet.as_view({"get": "list"})
audit_detail = AuditEventViewSet.as_view({"get": "retrieve"})
evidence_list = EvidenceViewSet.as_view({"get": "list", "post": "create"})
evidence_detail = EvidenceViewSet.as_view({"get": "retrieve"})
evidence_verify = EvidenceViewSet.as_view({"get": "verify"})
evidence_content = EvidenceViewSet.as_view({"get": "content"})
evidence_derive = EvidenceViewSet.as_view({"post": "derive"})
target_list = TargetViewSet.as_view({"get": "list", "post": "create"})
target_detail = TargetViewSet.as_view(
    {"get": "retrieve", "put": "update", "patch": "partial_update"}
)
endpoint_list = EndpointViewSet.as_view({"get": "list", "post": "create"})
endpoint_detail = EndpointViewSet.as_view(
    {"get": "retrieve", "put": "update", "patch": "partial_update"}
)
finding_list = FindingViewSet.as_view({"get": "list", "post": "create"})
finding_detail = FindingViewSet.as_view(
    {"get": "retrieve", "put": "update", "patch": "partial_update"}
)
finding_transition = FindingViewSet.as_view({"post": "transition"})
finding_transitions = FindingViewSet.as_view({"get": "transitions"})
finding_challenges = FindingViewSet.as_view({"get": "challenges", "post": "challenges"})
finding_challenge_resolve = FindingViewSet.as_view({"post": "resolve_challenge"})
approval_list = ApprovalRequestViewSet.as_view({"get": "list", "post": "create"})
approval_detail = ApprovalRequestViewSet.as_view({"get": "retrieve"})
approval_decide = ApprovalRequestViewSet.as_view({"post": "decide"})
approval_cancel = ApprovalRequestViewSet.as_view({"post": "cancel"})
event_list = EventViewSet.as_view({"get": "list"})
event_detail = EventViewSet.as_view({"get": "retrieve"})
task_list = TaskViewSet.as_view({"get": "list", "post": "create"})
task_detail = TaskViewSet.as_view(
    {"get": "retrieve", "put": "update", "patch": "partial_update"}
)
message_list = AgentMessageViewSet.as_view({"get": "list"})
message_detail = AgentMessageViewSet.as_view({"get": "retrieve"})
orchestration_list = OrchestrationDecisionViewSet.as_view({"get": "list"})
orchestration_detail = OrchestrationDecisionViewSet.as_view({"get": "retrieve"})
report_list = ReportViewSet.as_view({"get": "list", "post": "create"})
report_detail = ReportViewSet.as_view({"get": "retrieve"})
report_export = ReportViewSet.as_view({"get": "export"})
knowledge_list = KnowledgeProposalViewSet.as_view({"get": "list", "post": "create"})
knowledge_detail = KnowledgeProposalViewSet.as_view(
    {"get": "retrieve", "patch": "partial_update", "put": "partial_update"}
)
knowledge_submit = KnowledgeProposalViewSet.as_view({"post": "submit"})
knowledge_review = KnowledgeProposalViewSet.as_view({"post": "review"})
knowledge_catalog = KnowledgeCatalogView.as_view()

urlpatterns = [
    path("admin/", admin.site.urls),
    path("api/health/", live_health_view, name="health-check"),
    path("api/health/live/", live_health_view, name="health-live"),
    path("api/health/ready/", ready_health_view, name="health-ready"),
    path("api/knowledge/catalog/", knowledge_catalog, name="knowledge-catalog"),
    path("api/auth/", include("apps.accounts.urls")),
    path("api/", include(router.urls)),
    path(
        "api/engagements/<slug:engagement_slug>/scope-rules/",
        scope_list,
        name="engagement-scope-rule-list",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/scope-rules/<uuid:pk>/",
        scope_detail,
        name="engagement-scope-rule-detail",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/audit-events/",
        audit_list,
        name="engagement-audit-event-list",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/audit-events/<uuid:pk>/",
        audit_detail,
        name="engagement-audit-event-detail",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/evidence/",
        evidence_list,
        name="engagement-evidence-list",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/evidence/derive/",
        evidence_derive,
        name="engagement-evidence-derive",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/evidence/<uuid:pk>/",
        evidence_detail,
        name="engagement-evidence-detail",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/evidence/<uuid:pk>/verify/",
        evidence_verify,
        name="engagement-evidence-verify",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/evidence/<uuid:pk>/content/",
        evidence_content,
        name="engagement-evidence-content",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/targets/",
        target_list,
        name="engagement-target-list",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/targets/<uuid:pk>/",
        target_detail,
        name="engagement-target-detail",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/endpoints/",
        endpoint_list,
        name="engagement-endpoint-list",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/endpoints/<uuid:pk>/",
        endpoint_detail,
        name="engagement-endpoint-detail",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/findings/",
        finding_list,
        name="engagement-finding-list",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/findings/<uuid:pk>/",
        finding_detail,
        name="engagement-finding-detail",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/findings/<uuid:pk>/transition/",
        finding_transition,
        name="engagement-finding-transition",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/findings/<uuid:pk>/transitions/",
        finding_transitions,
        name="engagement-finding-transitions",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/findings/<uuid:pk>/challenges/",
        finding_challenges,
        name="engagement-finding-challenges",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/findings/<uuid:pk>/challenges/<uuid:challenge_id>/resolve/",
        finding_challenge_resolve,
        name="engagement-finding-challenge-resolve",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/approvals/",
        approval_list,
        name="engagement-approval-list",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/approvals/<uuid:pk>/",
        approval_detail,
        name="engagement-approval-detail",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/approvals/<uuid:pk>/decide/",
        approval_decide,
        name="engagement-approval-decide",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/approvals/<uuid:pk>/cancel/",
        approval_cancel,
        name="engagement-approval-cancel",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/events/",
        event_list,
        name="engagement-event-list",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/events/<uuid:pk>/",
        event_detail,
        name="engagement-event-detail",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/tasks/",
        task_list,
        name="engagement-task-list",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/tasks/<uuid:pk>/",
        task_detail,
        name="engagement-task-detail",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/messages/",
        message_list,
        name="engagement-agent-message-list",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/messages/<uuid:pk>/",
        message_detail,
        name="engagement-agent-message-detail",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/orchestration-decisions/",
        orchestration_list,
        name="engagement-orchestration-decision-list",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/orchestration-decisions/<uuid:pk>/",
        orchestration_detail,
        name="engagement-orchestration-decision-detail",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/reports/",
        report_list,
        name="engagement-report-list",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/reports/<uuid:pk>/",
        report_detail,
        name="engagement-report-detail",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/reports/<uuid:pk>/export/",
        report_export,
        name="engagement-report-export",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/knowledge/",
        knowledge_list,
        name="engagement-knowledge-list",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/knowledge/<uuid:pk>/",
        knowledge_detail,
        name="engagement-knowledge-detail",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/knowledge/<uuid:pk>/submit/",
        knowledge_submit,
        name="engagement-knowledge-submit",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/knowledge/<uuid:pk>/review/",
        knowledge_review,
        name="engagement-knowledge-review",
    ),
]
