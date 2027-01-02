from apps.agents.views import (
    AgentBudgetView,
    AgentMessageViewSet,
    AgentObservabilityView,
    AgentRunViewSet,
    ConflictViewSet,
    EngagementModelPolicyView,
    EngagementPlanViewSet,
    MessageRouteViewSet,
    OrchestrationDecisionViewSet,
    ProviderDefaultsView,
    ProviderHealthViewSet,
    ProviderRouteViewSet,
    SecretAccessAuditViewSet,
    SecretCredentialViewSet,
)
from apps.approvals.views import ApprovalRequestViewSet
from apps.engagements.views import (
    AuditEventViewSet,
    EngagementExecutionView,
    EngagementResumeView,
    EngagementStopView,
    EngagementViewSet,
    AssessmentCoverageView,
    ReconCoverageView,
    ReconExpansionView,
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
from apps.traffic.views import TrafficExchangeViewSet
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
recon_expansion = ReconExpansionView.as_view()
recon_coverage = ReconCoverageView.as_view()
assessment_coverage = AssessmentCoverageView.as_view()
evidence_list = EvidenceViewSet.as_view({"get": "list", "post": "create"})
evidence_detail = EvidenceViewSet.as_view({"get": "retrieve"})
evidence_verify = EvidenceViewSet.as_view({"get": "verify"})
evidence_content = EvidenceViewSet.as_view({"get": "content"})
evidence_derive = EvidenceViewSet.as_view({"post": "derive"})
evidence_findings = EvidenceViewSet.as_view({"get": "findings"})
evidence_review_finding = EvidenceViewSet.as_view({"post": "review_finding"})
evidence_redact = EvidenceViewSet.as_view({"post": "redact"})
evidence_review = EvidenceViewSet.as_view({"post": "review"})
evidence_rescan = EvidenceViewSet.as_view({"post": "rescan"})
evidence_purge = EvidenceViewSet.as_view({"post": "purge"})
evidence_retention = EvidenceViewSet.as_view({"get": "retention"})
evidence_retention_run = EvidenceViewSet.as_view({"post": "retention_run"})
evidence_legal_hold = EvidenceViewSet.as_view({"post": "legal_hold"})
evidence_legal_holds = EvidenceViewSet.as_view({"get": "legal_holds", "post": "legal_holds"})
evidence_release_legal_hold = EvidenceViewSet.as_view({"post": "release_legal_hold"})
evidence_purge_requests = EvidenceViewSet.as_view({"get": "purge_requests"})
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
task_rerun = TaskViewSet.as_view({"post": "rerun"})
message_list = AgentMessageViewSet.as_view({"get": "list", "post": "create"})
message_detail = AgentMessageViewSet.as_view({"get": "retrieve"})
message_inbox = AgentMessageViewSet.as_view({"get": "inbox"})
message_reply = AgentMessageViewSet.as_view({"post": "reply"})
message_read = AgentMessageViewSet.as_view({"post": "mark_read"})
message_unread = AgentMessageViewSet.as_view({"post": "mark_unread"})
message_thread = AgentMessageViewSet.as_view({"get": "thread"})
traffic_list = TrafficExchangeViewSet.as_view({"get": "list"})
traffic_detail = TrafficExchangeViewSet.as_view({"get": "retrieve"})
traffic_bind = TrafficExchangeViewSet.as_view({"post": "bind"})
traffic_unbind = TrafficExchangeViewSet.as_view({"post": "unbind"})
provider_route_list = ProviderRouteViewSet.as_view({"get": "list", "post": "create"})
provider_route_detail = ProviderRouteViewSet.as_view(
    {"get": "retrieve", "put": "update", "patch": "partial_update", "delete": "destroy"}
)
provider_defaults = ProviderDefaultsView.as_view()
provider_health_list = ProviderHealthViewSet.as_view({"get": "list"})
provider_health_detail = ProviderHealthViewSet.as_view({"get": "retrieve"})
secret_credential_list = SecretCredentialViewSet.as_view({"get": "list", "post": "create"})
secret_credential_detail = SecretCredentialViewSet.as_view(
    {"get": "retrieve", "put": "update", "patch": "partial_update"}
)
secret_credential_validate = SecretCredentialViewSet.as_view({"post": "validate_credential"})
secret_credential_rotate = SecretCredentialViewSet.as_view({"post": "rotate"})
secret_credential_revoke = SecretCredentialViewSet.as_view({"post": "revoke"})
secret_audit_list = SecretAccessAuditViewSet.as_view({"get": "list"})
secret_audit_detail = SecretAccessAuditViewSet.as_view({"get": "retrieve"})
message_route_list = MessageRouteViewSet.as_view({"get": "list"})
message_route_detail = MessageRouteViewSet.as_view({"get": "retrieve"})
orchestration_list = OrchestrationDecisionViewSet.as_view({"get": "list"})
orchestration_detail = OrchestrationDecisionViewSet.as_view({"get": "retrieve"})
agent_run_list = AgentRunViewSet.as_view({"get": "list"})
agent_run_detail = AgentRunViewSet.as_view({"get": "retrieve"})
agent_run_cancel = AgentRunViewSet.as_view({"post": "cancel"})
agent_run_requeue = AgentRunViewSet.as_view({"post": "requeue"})
agent_run_timeline = AgentRunViewSet.as_view({"get": "timeline"})
plan_list = EngagementPlanViewSet.as_view({"get": "list", "post": "create"})
plan_detail = EngagementPlanViewSet.as_view({"get": "retrieve"})
conflict_list = ConflictViewSet.as_view({"get": "list"})
conflict_detail = ConflictViewSet.as_view({"get": "retrieve"})
conflict_resolve = ConflictViewSet.as_view({"post": "resolve"})
report_list = ReportViewSet.as_view({"get": "list", "post": "create"})
report_detail = ReportViewSet.as_view({"get": "retrieve"})
report_export = ReportViewSet.as_view({"get": "export"})
report_submit_review = ReportViewSet.as_view({"post": "submit_review"})
report_review = ReportViewSet.as_view({"post": "review"})
report_release = ReportViewSet.as_view({"post": "release"})
report_diff = ReportViewSet.as_view({"get": "diff"})
report_regenerate = ReportViewSet.as_view({"post": "regenerate"})
report_evidence_readiness = ReportViewSet.as_view({"get": "evidence_readiness"})
report_evidence_prepare = ReportViewSet.as_view({"post": "prepare_evidence"})
knowledge_list = KnowledgeProposalViewSet.as_view({"get": "list", "post": "create"})
knowledge_detail = KnowledgeProposalViewSet.as_view(
    {"get": "retrieve", "patch": "partial_update", "put": "partial_update"}
)
knowledge_reviewers = KnowledgeProposalViewSet.as_view({"get": "reviewers"})
knowledge_submit = KnowledgeProposalViewSet.as_view({"post": "submit"})
knowledge_review = KnowledgeProposalViewSet.as_view({"post": "review"})
knowledge_diff = KnowledgeProposalViewSet.as_view({"get": "diff"})
knowledge_assign = KnowledgeProposalViewSet.as_view({"post": "assign"})
knowledge_retire = KnowledgeProposalViewSet.as_view({"post": "retire"})
knowledge_revalidate = KnowledgeProposalViewSet.as_view({"post": "revalidate"})
knowledge_revalidation_due = KnowledgeProposalViewSet.as_view(
    {"post": "revalidation_due"}
)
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
        "api/engagements/<slug:engagement_slug>/execution/",
        EngagementExecutionView.as_view(),
        name="engagement-execution",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/execution/stop/",
        EngagementStopView.as_view(),
        name="engagement-execution-stop",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/execution/resume/",
        EngagementResumeView.as_view(),
        name="engagement-execution-resume",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/recon/expansion/",
        recon_expansion,
        name="engagement-recon-expansion",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/recon/coverage/",
        recon_coverage,
        name="engagement-recon-coverage",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/assessment/coverage/",
        assessment_coverage,
        name="engagement-assessment-coverage",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/coverage/",
        assessment_coverage,
        name="engagement-coverage",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/traffic/",
        traffic_list,
        name="engagement-traffic-list",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/traffic/<uuid:pk>/",
        traffic_detail,
        name="engagement-traffic-detail",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/traffic/<uuid:pk>/bind/",
        traffic_bind,
        name="engagement-traffic-bind",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/traffic/<uuid:pk>/unbind/",
        traffic_unbind,
        name="engagement-traffic-unbind",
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
        "api/engagements/<slug:engagement_slug>/evidence/findings/",
        evidence_findings,
        name="engagement-evidence-findings",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/evidence/findings/<uuid:finding_id>/review/",
        evidence_review_finding,
        name="engagement-evidence-finding-review",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/evidence/retention/",
        evidence_retention,
        name="engagement-evidence-retention",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/evidence/retention/run/",
        evidence_retention_run,
        name="engagement-evidence-retention-run",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/evidence/legal-holds/",
        evidence_legal_holds,
        name="engagement-evidence-legal-holds",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/evidence/legal-holds/<uuid:hold_id>/release/",
        evidence_release_legal_hold,
        name="engagement-evidence-legal-hold-release",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/evidence/purge-requests/",
        evidence_purge_requests,
        name="engagement-evidence-purge-requests",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/evidence/<uuid:pk>/",
        evidence_detail,
        name="engagement-evidence-detail",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/evidence/<uuid:pk>/redact/",
        evidence_redact,
        name="engagement-evidence-redact",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/evidence/<uuid:pk>/review/",
        evidence_review,
        name="engagement-evidence-review",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/evidence/<uuid:pk>/rescan/",
        evidence_rescan,
        name="engagement-evidence-rescan",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/evidence/<uuid:pk>/purge/",
        evidence_purge,
        name="engagement-evidence-purge",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/evidence/<uuid:pk>/legal-hold/",
        evidence_legal_hold,
        name="engagement-evidence-legal-hold",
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
        "api/engagements/<slug:engagement_slug>/tasks/<uuid:pk>/rerun/",
        task_rerun,
        name="engagement-task-rerun",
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
        "api/engagements/<slug:engagement_slug>/messages/inbox/",
        message_inbox,
        name="engagement-agent-message-inbox",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/messages/<uuid:pk>/reply/",
        message_reply,
        name="engagement-agent-message-reply",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/messages/<uuid:pk>/read/",
        message_read,
        name="engagement-agent-message-read",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/messages/<uuid:pk>/unread/",
        message_unread,
        name="engagement-agent-message-unread",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/messages/<uuid:pk>/thread/",
        message_thread,
        name="engagement-agent-message-thread",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/message-routes/",
        message_route_list,
        name="engagement-message-route-list",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/message-routes/<uuid:pk>/",
        message_route_detail,
        name="engagement-message-route-detail",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/agent-runs/",
        agent_run_list,
        name="engagement-agent-run-list",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/agent-runs/observability/",
        AgentObservabilityView.as_view(),
        name="engagement-agent-observability",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/agent-runs/<uuid:pk>/",
        agent_run_detail,
        name="engagement-agent-run-detail",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/agent-runs/<uuid:pk>/cancel/",
        agent_run_cancel,
        name="engagement-agent-run-cancel",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/agent-runs/<uuid:pk>/requeue/",
        agent_run_requeue,
        name="engagement-agent-run-requeue",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/agent-runs/<uuid:pk>/timeline/",
        agent_run_timeline,
        name="engagement-agent-run-timeline",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/model-policy/",
        EngagementModelPolicyView.as_view(),
        name="engagement-model-policy",
    ),
    path(
        "api/provider-defaults/",
        provider_defaults,
        name="provider-defaults",
    ),
    path(
        "api/provider-routes/",
        provider_route_list,
        name="provider-route-list",
    ),
    path(
        "api/provider-routes/<uuid:pk>/",
        provider_route_detail,
        name="provider-route-detail",
    ),
    path(
        "api/provider-health/",
        provider_health_list,
        name="provider-health-list",
    ),
    path(
        "api/provider-health/<uuid:pk>/",
        provider_health_detail,
        name="provider-health-detail",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/secret-credentials/",
        secret_credential_list,
        name="engagement-secret-credential-list",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/secret-credentials/<uuid:pk>/",
        secret_credential_detail,
        name="engagement-secret-credential-detail",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/secret-credentials/<uuid:pk>/validate/",
        secret_credential_validate,
        name="engagement-secret-credential-validate",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/secret-credentials/<uuid:pk>/rotate/",
        secret_credential_rotate,
        name="engagement-secret-credential-rotate",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/secret-credentials/<uuid:pk>/revoke/",
        secret_credential_revoke,
        name="engagement-secret-credential-revoke",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/secret-access-audits/",
        secret_audit_list,
        name="engagement-secret-access-audit-list",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/secret-access-audits/<uuid:pk>/",
        secret_audit_detail,
        name="engagement-secret-access-audit-detail",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/agent-budget/",
        AgentBudgetView.as_view(),
        name="engagement-agent-budget",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/plans/",
        plan_list,
        name="engagement-plan-list",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/plans/<uuid:pk>/",
        plan_detail,
        name="engagement-plan-detail",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/conflicts/",
        conflict_list,
        name="engagement-conflict-list",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/conflicts/<uuid:pk>/",
        conflict_detail,
        name="engagement-conflict-detail",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/conflicts/<uuid:pk>/resolve/",
        conflict_resolve,
        name="engagement-conflict-resolve",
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
        "api/engagements/<slug:engagement_slug>/reports/evidence/readiness/",
        report_evidence_readiness,
        name="engagement-report-evidence-readiness",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/reports/evidence/prepare/",
        report_evidence_prepare,
        name="engagement-report-evidence-prepare",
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
        "api/engagements/<slug:engagement_slug>/reports/<uuid:pk>/submit-review/",
        report_submit_review,
        name="engagement-report-submit-review",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/reports/<uuid:pk>/review/",
        report_review,
        name="engagement-report-review",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/reports/<uuid:pk>/release/",
        report_release,
        name="engagement-report-release",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/reports/<uuid:pk>/diff/",
        report_diff,
        name="engagement-report-diff",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/reports/<uuid:pk>/regenerate/",
        report_regenerate,
        name="engagement-report-regenerate",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/knowledge/",
        knowledge_list,
        name="engagement-knowledge-list",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/knowledge/reviewers/",
        knowledge_reviewers,
        name="engagement-knowledge-reviewers",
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
    path(
        "api/engagements/<slug:engagement_slug>/knowledge/<uuid:pk>/diff/",
        knowledge_diff,
        name="engagement-knowledge-diff",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/knowledge/<uuid:pk>/assign/",
        knowledge_assign,
        name="engagement-knowledge-assign",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/knowledge/<uuid:pk>/retire/",
        knowledge_retire,
        name="engagement-knowledge-retire",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/knowledge/<uuid:pk>/revalidate/",
        knowledge_revalidate,
        name="engagement-knowledge-revalidate",
    ),
    path(
        "api/engagements/<slug:engagement_slug>/knowledge/<uuid:pk>/revalidation-due/",
        knowledge_revalidation_due,
        name="engagement-knowledge-revalidation-due",
    ),
]
