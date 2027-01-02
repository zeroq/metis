import { apiRequest, buildQuery } from "../lib/apiClient";
import type {
  ApprovalCreateInput,
  ApprovalRequest,
  AssessmentCoverageSummary,
  AuditEvent,
  CollaborationEvent,
  CreateEngagementInput,
  Engagement,
  ExecutionStatus,
  EvidenceArtifact,
  EvidenceCreateInput,
  EvidenceLegalHold,
  EvidencePurgeRequest,
  EvidenceRetentionSummary,
  EvidenceScanFinding,
  Endpoint,
  EndpointCreateInput,
  EvidenceVerification,
  Finding,
  FindingChallenge,
  FindingCreateInput,
  FindingTransition,
  FindingTransitionInput,
  HealthStatus,
  LoginInput,
  PaginatedResponse,
  ReconExpansionSummary,
  ScopeRule,
  ScopeRuleInput,
  SessionInfo,
  Task,
  TaskCreateInput,
  TaskStatus,
  Target,
  TargetCreateInput,
  TaskUpdateInput,
  UpdateEngagementInput,
  KnowledgeAssignInput,
  KnowledgeCatalogFilters,
  KnowledgeCreateInput,
  KnowledgeDiff,
  KnowledgeEntry,
  KnowledgeProposal,
  KnowledgeRevalidateInput,
  KnowledgeRetireInput,
  KnowledgeReviewInput,
  KnowledgeReviewer,
  Report,
  ReportCreateInput,
  ReportDiff,
  ReportEvidencePrepareResult,
  ReportEvidenceReadiness,
  ReportListItem,
  ReportRationaleInput,
  ReportReviewInput,
  AgentMessage,
  AgentMessageCreateInput,
  AgentMessageInboxResponse,
  AgentMessageReadState,
  AgentMessageReplyInput,
  AgentMessageThread,
  EngagementModelPolicyResponse,
  ModelPolicy,
  ProviderDefaultsSnapshot,
  ProviderDefaultsUpdateInput,
  ProviderHealth,
  ProviderRoute,
  ProviderRouteInput,
  SecretAccessAudit,
  SecretCredential,
  SecretCredentialInput,
  SecretCredentialRotateInput,
  SecretCredentialUpdateInput,
  AgentRun,
  BudgetSnapshot,
  BudgetUpdateInput,
  Conflict,
  ConflictResolveInput,
  EngagementPlan,
  EngagementPlanCreateInput,
  MessageRoute,
  ObservabilitySummary,
  OrchestrationDecision,
  RunTimelineEntry,
  TrafficBindInput,
  TrafficExchange,
  TrafficFilters,
  TrafficFindingBinding,
} from "../types/api";

function engagementPath(slug: string): string {
  return `/api/engagements/${encodeURIComponent(slug)}`;
}

function listParams(page?: number): string {
  return buildQuery({ page });
}

export const metisApi = {
  getHealth: () => apiRequest<HealthStatus>("/api/health/"),

  getSession: () => apiRequest<SessionInfo>("/api/auth/session/"),

  login: (input: LoginInput) =>
    apiRequest<SessionInfo>("/api/auth/login/", {
      method: "POST",
      body: input,
    }),

  logout: () => apiRequest<void>("/api/auth/logout/", { method: "POST" }),

  listEngagements: (page?: number) =>
    apiRequest<PaginatedResponse<Engagement>>(
      `/api/engagements/${listParams(page)}`,
    ),

  getEngagement: (slug: string) =>
    apiRequest<Engagement>(`${engagementPath(slug)}/`),

  createEngagement: (input: CreateEngagementInput) =>
    apiRequest<Engagement>("/api/engagements/", {
      method: "POST",
      body: input,
    }),

  updateEngagement: (slug: string, input: UpdateEngagementInput) =>
    apiRequest<Engagement>(`${engagementPath(slug)}/`, {
      method: "PATCH",
      body: input,
    }),

  archiveEngagement: (slug: string) =>
    apiRequest<void>(`${engagementPath(slug)}/`, { method: "DELETE" }),

  permanentlyDeleteEngagement: (slug: string, confirmationSlug: string) =>
    apiRequest<void>(`${engagementPath(slug)}/permanent-delete/`, {
      method: "DELETE",
      body: { confirmation_slug: confirmationSlug },
    }),

  getExecutionStatus: (slug: string) =>
    apiRequest<ExecutionStatus>(`${engagementPath(slug)}/execution/`),

  stopExecution: (slug: string, reason = "") =>
    apiRequest<ExecutionStatus>(`${engagementPath(slug)}/execution/stop/`, {
      method: "POST",
      body: { reason },
    }),

  resumeExecution: (slug: string, rationale = "") =>
    apiRequest<ExecutionStatus>(`${engagementPath(slug)}/execution/resume/`, {
      method: "POST",
      body: { rationale },
    }),

  listScopeRules: (slug: string, page?: number) =>
    apiRequest<PaginatedResponse<ScopeRule>>(
      `${engagementPath(slug)}/scope-rules/${listParams(page)}`,
    ),

  createScopeRule: (slug: string, input: ScopeRuleInput) =>
    apiRequest<ScopeRule>(`${engagementPath(slug)}/scope-rules/`, {
      method: "POST",
      body: input,
    }),

  updateScopeRule: (
    slug: string,
    ruleId: string,
    input: Partial<ScopeRuleInput>,
  ) =>
    apiRequest<ScopeRule>(
      `${engagementPath(slug)}/scope-rules/${encodeURIComponent(ruleId)}/`,
      { method: "PATCH", body: input },
    ),

  deleteScopeRule: (slug: string, ruleId: string) =>
    apiRequest<void>(
      `${engagementPath(slug)}/scope-rules/${encodeURIComponent(ruleId)}/`,
      { method: "DELETE" },
    ),

  getReconExpansion: (slug: string) =>
    apiRequest<ReconExpansionSummary>(
      `${engagementPath(slug)}/recon/expansion/`,
    ),

  getAssessmentCoverage: (slug: string) =>
    apiRequest<AssessmentCoverageSummary>(
      `${engagementPath(slug)}/assessment/coverage/`,
    ),

  listAuditEvents: (slug: string, page?: number) =>
    apiRequest<PaginatedResponse<AuditEvent>>(
      `${engagementPath(slug)}/audit-events/${listParams(page)}`,
    ),

  listEvents: (
    slug: string,
    options: { page?: number; after?: string } = {},
  ) =>
    apiRequest<PaginatedResponse<CollaborationEvent>>(
      `${engagementPath(slug)}/events/${buildQuery({
        page: options.page,
        after: options.after,
      })}`,
    ),

  listTasks: (
    slug: string,
    options: { page?: number; status?: TaskStatus } = {},
  ) =>
    apiRequest<PaginatedResponse<Task>>(
      `${engagementPath(slug)}/tasks/${buildQuery({
        page: options.page,
        status: options.status,
      })}`,
    ),

  getTask: (slug: string, taskId: string) =>
    apiRequest<Task>(
      `${engagementPath(slug)}/tasks/${encodeURIComponent(taskId)}/`,
    ),

  createTask: (slug: string, input: TaskCreateInput) =>
    apiRequest<Task>(`${engagementPath(slug)}/tasks/`, {
      method: "POST",
      body: input,
    }),

  updateTask: (slug: string, taskId: string, input: TaskUpdateInput) =>
    apiRequest<Task>(
      `${engagementPath(slug)}/tasks/${encodeURIComponent(taskId)}/`,
      { method: "PATCH", body: input },
    ),

  rerunTask: (slug: string, taskId: string, rationale = "") =>
    apiRequest<Task>(
      `${engagementPath(slug)}/tasks/${encodeURIComponent(taskId)}/rerun/`,
      { method: "POST", body: { rationale } },
    ),

  listEvidence: (
    slug: string,
    options: {
      page?: number;
      task_id?: string;
      finding_id?: string;
      endpoint_id?: string;
      target_id?: string;
      classification?: string;
      capture_source?: string;
      redaction_status?: string;
      scan_status?: string;
      requires_review?: boolean;
    } = {},
  ) =>
    apiRequest<PaginatedResponse<EvidenceArtifact>>(
      `${engagementPath(slug)}/evidence/${buildQuery(options)}`,
    ),

  getEvidence: (slug: string, evidenceId: string) =>
    apiRequest<EvidenceArtifact>(
      `${engagementPath(slug)}/evidence/${encodeURIComponent(evidenceId)}/`,
    ),

  createEvidence: (slug: string, input: EvidenceCreateInput) =>
    apiRequest<EvidenceArtifact>(`${engagementPath(slug)}/evidence/`, {
      method: "POST",
      body: input,
    }),

  deriveEvidence: (slug: string, input: EvidenceCreateInput) =>
    apiRequest<EvidenceArtifact>(`${engagementPath(slug)}/evidence/derive/`, {
      method: "POST",
      body: input,
    }),

  verifyEvidence: (slug: string, evidenceId: string) =>
    apiRequest<EvidenceVerification>(
      `${engagementPath(slug)}/evidence/${encodeURIComponent(evidenceId)}/verify/`,
    ),

  getEvidenceContent: (
    slug: string,
    evidenceId: string,
    options: { original?: boolean; reason?: string } = {},
  ) =>
    apiRequest<string>(
      `${engagementPath(slug)}/evidence/${encodeURIComponent(evidenceId)}/content/${buildQuery(options)}`,
      { responseType: "text" },
    ),

  downloadEvidenceContent: (
    slug: string,
    evidenceId: string,
    options: { original?: boolean; reason?: string } = {},
  ) =>
    apiRequest<Blob>(
      `${engagementPath(slug)}/evidence/${encodeURIComponent(evidenceId)}/content/${buildQuery(options)}`,
      { responseType: "blob" },
    ),

  redactEvidence: (slug: string, evidenceId: string, derivationReason = "") =>
    apiRequest<EvidenceArtifact>(
      `${engagementPath(slug)}/evidence/${encodeURIComponent(evidenceId)}/redact/`,
      { method: "POST", body: { derivation_reason: derivationReason } },
    ),

  reviewEvidence: (
    slug: string,
    evidenceId: string,
    input: { decision: string; rationale?: string },
  ) =>
    apiRequest<EvidenceArtifact>(
      `${engagementPath(slug)}/evidence/${encodeURIComponent(evidenceId)}/review/`,
      { method: "POST", body: input },
    ),

  listEvidenceFindings: (
    slug: string,
    options: { status?: string; category?: string; artifact_id?: string; open?: boolean } = {},
  ) =>
    apiRequest<EvidenceScanFinding[]>(
      `${engagementPath(slug)}/evidence/findings/${buildQuery(options)}`,
    ),

  reviewEvidenceFinding: (
    slug: string,
    findingId: string,
    input: { decision: string; rationale?: string },
  ) =>
    apiRequest<EvidenceScanFinding>(
      `${engagementPath(slug)}/evidence/findings/${encodeURIComponent(findingId)}/review/`,
      { method: "POST", body: input },
    ),

  purgeEvidence: (slug: string, evidenceId: string, input: { reason?: string; force?: boolean } = {}) =>
    apiRequest<{
      artifact?: EvidenceArtifact;
      purge_request?: EvidencePurgeRequest;
      detail?: string;
      approval_id?: string;
      approval_status?: string;
      action_type?: string;
      expires_at?: string;
    }>(
      `${engagementPath(slug)}/evidence/${encodeURIComponent(evidenceId)}/purge/`,
      { method: "POST", body: input },
    ),

  getEvidenceRetention: (slug: string) =>
    apiRequest<EvidenceRetentionSummary>(
      `${engagementPath(slug)}/evidence/retention/`,
    ),

  runEvidenceRetention: (slug: string, dryRun = false) =>
    apiRequest<EvidenceRetentionSummary>(
      `${engagementPath(slug)}/evidence/retention/run/`,
      { method: "POST", body: { dry_run: dryRun } },
    ),

  listEvidenceLegalHolds: (slug: string) =>
    apiRequest<EvidenceLegalHold[]>(
      `${engagementPath(slug)}/evidence/legal-holds/`,
    ),

  placeEvidenceLegalHold: (
    slug: string,
    input: { artifact_id?: string; reason: string; reference?: string },
  ) =>
    apiRequest<EvidenceLegalHold>(
      `${engagementPath(slug)}/evidence/legal-holds/`,
      { method: "POST", body: input },
    ),

  releaseEvidenceLegalHold: (slug: string, holdId: string, reason = "") =>
    apiRequest<EvidenceLegalHold>(
      `${engagementPath(slug)}/evidence/legal-holds/${encodeURIComponent(holdId)}/release/`,
      { method: "POST", body: { reason } },
    ),

  listTargets: (slug: string) =>
    apiRequest<PaginatedResponse<Target>>(
      `${engagementPath(slug)}/targets/`,
    ),

  createTarget: (slug: string, input: TargetCreateInput) =>
    apiRequest<Target>(`${engagementPath(slug)}/targets/`, {
      method: "POST",
      body: input,
    }),

  listEndpoints: (slug: string, targetId?: string) =>
    apiRequest<PaginatedResponse<Endpoint>>(
      `${engagementPath(slug)}/endpoints/${buildQuery({ target: targetId })}`,
    ),

  createEndpoint: (slug: string, input: EndpointCreateInput) =>
    apiRequest<Endpoint>(`${engagementPath(slug)}/endpoints/`, {
      method: "POST",
      body: input,
    }),

  listTraffic: (slug: string, filters: TrafficFilters = {}) =>
    apiRequest<PaginatedResponse<TrafficExchange>>(
      `${engagementPath(slug)}/traffic/${buildQuery(filters)}`,
    ),

  getTrafficExchange: (slug: string, exchangeId: string) =>
    apiRequest<TrafficExchange>(
      `${engagementPath(slug)}/traffic/${encodeURIComponent(exchangeId)}/`,
    ),

  bindTrafficExchange: (
    slug: string,
    exchangeId: string,
    input: TrafficBindInput,
  ) =>
    apiRequest<TrafficFindingBinding>(
      `${engagementPath(slug)}/traffic/${encodeURIComponent(exchangeId)}/bind/`,
      { method: "POST", body: input },
    ),

  unbindTrafficExchange: (slug: string, exchangeId: string, findingId: string) =>
    apiRequest<void>(
      `${engagementPath(slug)}/traffic/${encodeURIComponent(exchangeId)}/unbind/`,
      { method: "POST", body: { finding_id: findingId } },
    ),

  listFindings: (slug: string) =>
    apiRequest<PaginatedResponse<Finding>>(
      `${engagementPath(slug)}/findings/`,
    ),

  createFinding: (slug: string, input: FindingCreateInput) =>
    apiRequest<Finding>(`${engagementPath(slug)}/findings/`, {
      method: "POST",
      body: input,
    }),

  transitionFinding: (
    slug: string,
    findingId: string,
    input: FindingTransitionInput,
  ) =>
    apiRequest<Finding>(
      `${engagementPath(slug)}/findings/${encodeURIComponent(findingId)}/transition/`,
      { method: "POST", body: input },
    ),

  listFindingTransitions: (slug: string, findingId: string) =>
    apiRequest<FindingTransition[]>(
      `${engagementPath(slug)}/findings/${encodeURIComponent(findingId)}/transitions/`,
    ),

  createFindingChallenge: (
    slug: string,
    findingId: string,
    input: { message: string; kind?: string; agent_name?: string },
  ) =>
    apiRequest<FindingChallenge>(
      `${engagementPath(slug)}/findings/${encodeURIComponent(findingId)}/challenges/`,
      { method: "POST", body: input },
    ),

  resolveFindingChallenge: (
    slug: string,
    findingId: string,
    challengeId: string,
    input: { resolution: string; status?: string },
  ) =>
    apiRequest<FindingChallenge>(
      `${engagementPath(slug)}/findings/${encodeURIComponent(findingId)}/challenges/${encodeURIComponent(challengeId)}/resolve/`,
      { method: "POST", body: input },
    ),

  listApprovals: (slug: string) =>
    apiRequest<PaginatedResponse<ApprovalRequest>>(
      `${engagementPath(slug)}/approvals/`,
    ),

  createApproval: (slug: string, input: ApprovalCreateInput) =>
    apiRequest<ApprovalRequest>(`${engagementPath(slug)}/approvals/`, {
      method: "POST",
      body: input,
    }),

  decideApproval: (
    slug: string,
    approvalId: string,
    input: {
      decision: "APPROVED" | "DENIED";
      rationale?: string;
      constraints?: Record<string, unknown>;
    },
  ) =>
    apiRequest<ApprovalRequest>(
      `${engagementPath(slug)}/approvals/${encodeURIComponent(approvalId)}/decide/`,
      { method: "POST", body: input },
    ),

  cancelApproval: (slug: string, approvalId: string) =>
    apiRequest<ApprovalRequest>(
      `${engagementPath(slug)}/approvals/${encodeURIComponent(approvalId)}/cancel/`,
      { method: "POST" },
    ),

  // Reports
  listReports: (slug: string) =>
    apiRequest<ReportListItem[]>(
      `${engagementPath(slug)}/reports/`,
    ),

  getReportEvidenceReadiness: (slug: string) =>
    apiRequest<ReportEvidenceReadiness>(
      `${engagementPath(slug)}/reports/evidence/readiness/`,
    ),

  prepareReportEvidence: (slug: string, artifactIds?: string[]) =>
    apiRequest<ReportEvidencePrepareResult>(
      `${engagementPath(slug)}/reports/evidence/prepare/`,
      {
        method: "POST",
        body: artifactIds ? { artifact_ids: artifactIds } : {},
      },
    ),

  createReport: (slug: string, input: ReportCreateInput) =>
    apiRequest<Report>(`${engagementPath(slug)}/reports/`, {
      method: "POST",
      body: input,
    }),

  getReport: (slug: string, reportId: string) =>
    apiRequest<Report>(
      `${engagementPath(slug)}/reports/${encodeURIComponent(reportId)}/`,
    ),

  exportReport: (
    slug: string,
    reportId: string,
    format: "markdown" | "json" | "html" | "pdf",
  ) =>
    apiRequest<Blob>(
      `${engagementPath(slug)}/reports/${encodeURIComponent(reportId)}/export/?format=${format}`,
      { responseType: "blob" },
    ),

  submitReportForReview: (
    slug: string,
    reportId: string,
    input: ReportRationaleInput,
  ) =>
    apiRequest<Report>(
      `${engagementPath(slug)}/reports/${encodeURIComponent(reportId)}/submit-review/`,
      { method: "POST", body: input },
    ),

  reviewReport: (
    slug: string,
    reportId: string,
    input: ReportReviewInput,
  ) =>
    apiRequest<Report>(
      `${engagementPath(slug)}/reports/${encodeURIComponent(reportId)}/review/`,
      { method: "POST", body: input },
    ),

  releaseReport: (
    slug: string,
    reportId: string,
    input: ReportRationaleInput,
  ) =>
    apiRequest<Report>(
      `${engagementPath(slug)}/reports/${encodeURIComponent(reportId)}/release/`,
      { method: "POST", body: input },
    ),

  getReportDiff: (slug: string, reportId: string) =>
    apiRequest<ReportDiff>(
      `${engagementPath(slug)}/reports/${encodeURIComponent(reportId)}/diff/`,
    ),

  regenerateReport: (slug: string, reportId: string) =>
    apiRequest<Report>(
      `${engagementPath(slug)}/reports/${encodeURIComponent(reportId)}/regenerate/`,
      { method: "POST", body: {} },
    ),

  // Knowledge
  listKnowledgeProposals: (slug: string) =>
    apiRequest<KnowledgeProposal[]>(
      `${engagementPath(slug)}/knowledge/`,
    ),

  createKnowledgeProposal: (slug: string, input: KnowledgeCreateInput) =>
    apiRequest<KnowledgeProposal>(`${engagementPath(slug)}/knowledge/`, {
      method: "POST",
      body: input,
    }),

  getKnowledgeProposal: (slug: string, proposalId: string) =>
    apiRequest<KnowledgeProposal>(
      `${engagementPath(slug)}/knowledge/${encodeURIComponent(proposalId)}/`,
    ),

  updateKnowledgeProposal: (
    slug: string,
    proposalId: string,
    input: Partial<KnowledgeCreateInput>,
  ) =>
    apiRequest<KnowledgeProposal>(
      `${engagementPath(slug)}/knowledge/${encodeURIComponent(proposalId)}/`,
      { method: "PATCH", body: input },
    ),

  submitKnowledgeProposal: (slug: string, proposalId: string) =>
    apiRequest<KnowledgeProposal>(
      `${engagementPath(slug)}/knowledge/${encodeURIComponent(proposalId)}/submit/`,
      { method: "POST" },
    ),

  reviewKnowledgeProposal: (
    slug: string,
    proposalId: string,
    input: KnowledgeReviewInput,
  ) =>
    apiRequest<KnowledgeProposal>(
      `${engagementPath(slug)}/knowledge/${encodeURIComponent(proposalId)}/review/`,
      { method: "POST", body: input },
    ),

  getKnowledgeProposalDiff: (slug: string, proposalId: string) =>
    apiRequest<KnowledgeDiff>(
      `${engagementPath(slug)}/knowledge/${encodeURIComponent(proposalId)}/diff/`,
    ),

  assignKnowledgeProposal: (
    slug: string,
    proposalId: string,
    input: KnowledgeAssignInput,
  ) =>
    apiRequest<KnowledgeProposal>(
      `${engagementPath(slug)}/knowledge/${encodeURIComponent(proposalId)}/assign/`,
      { method: "POST", body: input },
    ),

  retireKnowledgeProposal: (
    slug: string,
    proposalId: string,
    input: KnowledgeRetireInput,
  ) =>
    apiRequest<KnowledgeProposal>(
      `${engagementPath(slug)}/knowledge/${encodeURIComponent(proposalId)}/retire/`,
      { method: "POST", body: input },
    ),

  revalidateKnowledgeProposal: (
    slug: string,
    proposalId: string,
    input: KnowledgeRevalidateInput,
  ) =>
    apiRequest<KnowledgeProposal>(
      `${engagementPath(slug)}/knowledge/${encodeURIComponent(proposalId)}/revalidate/`,
      { method: "POST", body: input },
    ),

  flagKnowledgeProposalRevalidationDue: (
    slug: string,
    proposalId: string,
    input: { rationale?: string },
  ) =>
    apiRequest<KnowledgeProposal>(
      `${engagementPath(slug)}/knowledge/${encodeURIComponent(proposalId)}/revalidation-due/`,
      { method: "POST", body: input },
    ),

  listKnowledgeReviewers: (slug: string) =>
    apiRequest<KnowledgeReviewer[]>(
      `${engagementPath(slug)}/knowledge/reviewers/`,
    ),

  listKnowledgeEntries: (filters: KnowledgeCatalogFilters = {}) =>
    apiRequest<KnowledgeEntry[]>(
      `/api/knowledge/catalog/${buildQuery(
        filters as Record<
          string,
          string | number | boolean | null | undefined
        >,
      )}`,
    ),

  // Agent runs and observability (#29)
  listAgentRuns: (
    slug: string,
    options: { status?: string; task?: string; agent_role?: string; page?: number } = {},
  ) =>
    apiRequest<PaginatedResponse<AgentRun>>(
      `${engagementPath(slug)}/agent-runs/${buildQuery(options)}`,
    ),

  getAgentRun: (slug: string, runId: string) =>
    apiRequest<AgentRun>(
      `${engagementPath(slug)}/agent-runs/${encodeURIComponent(runId)}/`,
    ),

  getAgentRunTimeline: (slug: string, runId: string) =>
    apiRequest<{ run_id: string; timeline: RunTimelineEntry[] }>(
      `${engagementPath(slug)}/agent-runs/${encodeURIComponent(runId)}/timeline/`,
    ),

  cancelAgentRun: (slug: string, runId: string, rationale = "") =>
    apiRequest<AgentRun>(
      `${engagementPath(slug)}/agent-runs/${encodeURIComponent(runId)}/cancel/`,
      { method: "POST", body: { rationale } },
    ),

  requeueAgentRun: (slug: string, runId: string, rationale = "") =>
    apiRequest<{
      run: AgentRun;
      task_id: string;
      task_status: string;
      attempt_count: number;
      next_attempt: number;
    }>(
      `${engagementPath(slug)}/agent-runs/${encodeURIComponent(runId)}/requeue/`,
      { method: "POST", body: { rationale } },
    ),

  getAgentObservability: (slug: string) =>
    apiRequest<ObservabilitySummary>(
      `${engagementPath(slug)}/agent-runs/observability/`,
    ),

  getAgentBudget: (slug: string) =>
    apiRequest<BudgetSnapshot>(`${engagementPath(slug)}/agent-budget/`),

  updateAgentBudget: (slug: string, input: BudgetUpdateInput) =>
    apiRequest<BudgetSnapshot>(`${engagementPath(slug)}/agent-budget/`, {
      method: "PUT",
      body: input,
    }),

  // Collaboration routing, plans, and conflicts (#30)
  listMessages: (
    slug: string,
    options: {
      page?: number;
      message_type?: string;
      task?: string;
      recipient_type?: string;
      recipient_role?: string;
      thread_id?: string;
      agent_run?: string;
    } = {},
  ) =>
    apiRequest<PaginatedResponse<AgentMessage>>(
      `${engagementPath(slug)}/messages/${buildQuery(options)}`,
    ),

  createMessage: (slug: string, input: AgentMessageCreateInput) =>
    apiRequest<AgentMessage>(`${engagementPath(slug)}/messages/`, {
      method: "POST",
      body: input,
    }),

  listMessageRoutes: (
    slug: string,
    options: { page?: number; status?: string; recipient_type?: string } = {},
  ) =>
    apiRequest<PaginatedResponse<MessageRoute>>(
      `${engagementPath(slug)}/message-routes/${buildQuery(options)}`,
    ),

  listPlans: (slug: string, options: { status?: string; page?: number } = {}) =>
    apiRequest<PaginatedResponse<EngagementPlan>>(
      `${engagementPath(slug)}/plans/${buildQuery(options)}`,
    ),

  createPlan: (slug: string, input: EngagementPlanCreateInput) =>
    apiRequest<EngagementPlan>(`${engagementPath(slug)}/plans/`, {
      method: "POST",
      body: input,
    }),

  listConflicts: (
    slug: string,
    options: { status?: string; kind?: string; page?: number } = {},
  ) =>
    apiRequest<PaginatedResponse<Conflict>>(
      `${engagementPath(slug)}/conflicts/${buildQuery(options)}`,
    ),

  resolveConflict: (slug: string, conflictId: string, input: ConflictResolveInput) =>
    apiRequest<Conflict>(
      `${engagementPath(slug)}/conflicts/${encodeURIComponent(conflictId)}/resolve/`,
      { method: "POST", body: input },
    ),

  listOrchestrationDecisions: (
    slug: string,
    options: { action?: string; task?: string; page?: number } = {},
  ) =>
    apiRequest<PaginatedResponse<OrchestrationDecision>>(
      `${engagementPath(slug)}/orchestration-decisions/${buildQuery(options)}`,
    ),

  // Human-in-the-loop inbox (#27)
  listMessageInbox: (
    slug: string,
    options: { status?: string; message_type?: string; page?: number } = {},
  ) =>
    apiRequest<AgentMessageInboxResponse>(
      `${engagementPath(slug)}/messages/inbox/${buildQuery(options)}`,
    ),

  replyToMessage: (
    slug: string,
    messageId: string,
    input: AgentMessageReplyInput,
  ) =>
    apiRequest<AgentMessage>(
      `${engagementPath(slug)}/messages/${encodeURIComponent(messageId)}/reply/`,
      { method: "POST", body: input },
    ),

  markMessageRead: (slug: string, messageId: string) =>
    apiRequest<AgentMessageReadState>(
      `${engagementPath(slug)}/messages/${encodeURIComponent(messageId)}/read/`,
      { method: "POST" },
    ),

  markMessageUnread: (slug: string, messageId: string) =>
    apiRequest<AgentMessageReadState>(
      `${engagementPath(slug)}/messages/${encodeURIComponent(messageId)}/unread/`,
      { method: "POST" },
    ),

  getMessageThread: (slug: string, messageId: string) =>
    apiRequest<AgentMessageThread>(
      `${engagementPath(slug)}/messages/${encodeURIComponent(messageId)}/thread/`,
    ),

  // Provider routing and per-engagement model policy (#28)
  getModelPolicy: (slug: string) =>
    apiRequest<EngagementModelPolicyResponse>(
      `${engagementPath(slug)}/model-policy/`,
    ),

  updateModelPolicy: (
    slug: string,
    modelPolicy: ModelPolicy,
    rationale = "",
  ) =>
    apiRequest<EngagementModelPolicyResponse>(
      `${engagementPath(slug)}/model-policy/`,
      { method: "PUT", body: { model_policy: modelPolicy, rationale } },
    ),

  getProviderDefaults: (
    options: {
      engagement?: string;
      task?: string;
      agent_role?: string;
      capability_tier?: string;
    } = {},
  ) =>
    apiRequest<ProviderDefaultsSnapshot>(
      `/api/provider-defaults/${buildQuery(options)}`,
    ),

  updateProviderDefaults: (input: ProviderDefaultsUpdateInput) =>
    apiRequest<ProviderDefaultsSnapshot>("/api/provider-defaults/", {
      method: "PUT",
      body: input,
    }),

  listProviderRoutes: () =>
    apiRequest<PaginatedResponse<ProviderRoute>>("/api/provider-routes/"),

  createProviderRoute: (input: ProviderRouteInput) =>
    apiRequest<ProviderRoute>("/api/provider-routes/", {
      method: "POST",
      body: input,
    }),

  updateProviderRoute: (
    routeId: string,
    input: Partial<ProviderRouteInput>,
  ) =>
    apiRequest<ProviderRoute>(
      `/api/provider-routes/${encodeURIComponent(routeId)}/`,
      { method: "PATCH", body: input },
    ),

  deleteProviderRoute: (routeId: string) =>
    apiRequest<void>(`/api/provider-routes/${encodeURIComponent(routeId)}/`, {
      method: "DELETE",
    }),

  listProviderHealth: (
    options: { provider?: string; status?: string } = {},
  ) =>
    apiRequest<PaginatedResponse<ProviderHealth>>(
      `/api/provider-health/${buildQuery(options)}`,
    ),

  // Secret manager credentials and sanitized audit (#31)
  listSecretCredentials: (
    slug: string,
    options: { provider?: string; backend?: string; status?: string } = {},
  ) =>
    apiRequest<PaginatedResponse<SecretCredential>>(
      `${engagementPath(slug)}/secret-credentials/${buildQuery(options)}`,
    ),

  createSecretCredential: (slug: string, input: SecretCredentialInput) =>
    apiRequest<SecretCredential>(
      `${engagementPath(slug)}/secret-credentials/`,
      { method: "POST", body: input },
    ),

  updateSecretCredential: (
    slug: string,
    credentialId: string,
    input: SecretCredentialUpdateInput,
  ) =>
    apiRequest<SecretCredential>(
      `${engagementPath(slug)}/secret-credentials/${encodeURIComponent(credentialId)}/`,
      { method: "PATCH", body: input },
    ),

  validateSecretCredential: (slug: string, credentialId: string) =>
    apiRequest<SecretCredential>(
      `${engagementPath(slug)}/secret-credentials/${encodeURIComponent(credentialId)}/validate/`,
      { method: "POST", body: {} },
    ),

  rotateSecretCredential: (
    slug: string,
    credentialId: string,
    input: SecretCredentialRotateInput,
  ) =>
    apiRequest<SecretCredential>(
      `${engagementPath(slug)}/secret-credentials/${encodeURIComponent(credentialId)}/rotate/`,
      { method: "POST", body: input },
    ),

  revokeSecretCredential: (
    slug: string,
    credentialId: string,
    rationale = "",
  ) =>
    apiRequest<SecretCredential>(
      `${engagementPath(slug)}/secret-credentials/${encodeURIComponent(credentialId)}/revoke/`,
      { method: "POST", body: { rationale } },
    ),

  listSecretAccessAudits: (
    slug: string,
    options: {
      provider?: string;
      action?: string;
      success?: string;
      page?: number;
    } = {},
  ) =>
    apiRequest<PaginatedResponse<SecretAccessAudit>>(
      `${engagementPath(slug)}/secret-access-audits/${buildQuery(options)}`,
    ),
};
