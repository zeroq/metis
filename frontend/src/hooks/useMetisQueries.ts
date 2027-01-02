import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import { metisApi } from "../services/metisApi";
import type {
  AgentMessageCreateInput,
  AgentMessageReplyInput,
  ApprovalCreateInput,
  BudgetUpdateInput,
  ConflictResolveInput,
  CreateEngagementInput,
  EndpointCreateInput,
  EvidenceCreateInput,
  FindingCreateInput,
  FindingTransitionInput,
  EngagementPlanCreateInput,
  KnowledgeAssignInput,
  KnowledgeCatalogFilters,
  KnowledgeCreateInput,
  KnowledgeRevalidateInput,
  KnowledgeRetireInput,
  KnowledgeReviewInput,
  LoginInput,
  ModelPolicy,
  ProviderDefaultsUpdateInput,
  ProviderRouteInput,
  ReportCreateInput,
  ReportRationaleInput,
  ReportReviewInput,
  SecretCredentialInput,
  SecretCredentialRotateInput,
  ScopeRuleInput,
  TargetCreateInput,
  TaskCreateInput,
  TaskStatus,
  TaskUpdateInput,
  TrafficBindInput,
  TrafficFilters,
  UpdateEngagementInput,
} from "../types/api";

export const queryKeys = {
  session: ["session"] as const,
  health: ["health"] as const,
  engagements: ["engagements"] as const,
  engagementList: (page: number) => ["engagements", "list", { page }] as const,
  engagement: (slug: string) => ["engagements", "detail", slug] as const,
  executionStatus: (slug: string) =>
    ["engagements", slug, "execution-status"] as const,
  scopeRules: (slug: string) => ["engagements", slug, "scope-rules"] as const,
  scopeRulePage: (slug: string, page: number) =>
    ["engagements", slug, "scope-rules", { page }] as const,
  reconExpansion: (slug: string) =>
    ["engagements", slug, "recon-expansion"] as const,
  assessmentCoverage: (slug: string) =>
    ["engagements", slug, "assessment-coverage"] as const,
  auditEvents: (slug: string) => ["engagements", slug, "audit-events"] as const,
  evidence: (slug: string) => ["engagements", slug, "evidence"] as const,
  evidenceContent: (slug: string, evidenceId: string) =>
    ["engagements", slug, "evidence", evidenceId, "content"] as const,
  evidenceFindings: (slug: string) =>
    ["engagements", slug, "evidence", "findings"] as const,
  evidenceRetention: (slug: string) =>
    ["engagements", slug, "evidence", "retention"] as const,
  evidenceLegalHolds: (slug: string) =>
    ["engagements", slug, "evidence", "legal-holds"] as const,
  events: (slug: string, after?: string) =>
    ["engagements", slug, "events", { after: after ?? null }] as const,
  tasks: (slug: string, status?: string) =>
    ["engagements", slug, "tasks", { status: status ?? null }] as const,
  task: (slug: string, taskId: string) =>
    ["engagements", slug, "task", taskId] as const,
  targets: (slug: string) => ["engagements", slug, "targets"] as const,
  endpoints: (slug: string) => ["engagements", slug, "endpoints"] as const,
  findings: (slug: string) => ["engagements", slug, "findings"] as const,
  traffic: (slug: string) => ["engagements", slug, "traffic"] as const,
  trafficExchange: (slug: string, exchangeId: string) =>
    ["engagements", slug, "traffic", exchangeId] as const,
  approvals: (slug: string) => ["engagements", slug, "approvals"] as const,
  reports: (slug: string) => ["engagements", slug, "reports"] as const,
  knowledgeProposals: (slug: string) =>
    ["engagements", slug, "knowledge-proposals"] as const,
  knowledgeEntries: (filters: KnowledgeCatalogFilters = {}) =>
    ["knowledge", "entries", filters] as const,
  agentRuns: (
    slug: string,
    filters: { status?: string; task?: string; agent_role?: string } = {},
  ) =>
    [
      "engagements",
      slug,
      "agent-runs",
      {
        status: filters.status ?? null,
        task: filters.task ?? null,
        agent_role: filters.agent_role ?? null,
      },
    ] as const,
  agentRun: (slug: string, runId: string) =>
    ["engagements", slug, "agent-run", runId] as const,
  agentObservability: (slug: string) =>
    ["engagements", slug, "agent-observability"] as const,
  agentBudget: (slug: string) => ["engagements", slug, "agent-budget"] as const,
  messages: (
    slug: string,
    filters: {
      message_type?: string;
      task?: string;
      recipient_role?: string;
      thread_id?: string;
    } = {},
  ) =>
    [
      "engagements",
      slug,
      "messages",
      {
        message_type: filters.message_type ?? null,
        task: filters.task ?? null,
        recipient_role: filters.recipient_role ?? null,
        thread_id: filters.thread_id ?? null,
      },
    ] as const,
  messageRoutes: (slug: string, status?: string) =>
    ["engagements", slug, "message-routes", { status: status ?? null }] as const,
  plans: (slug: string) => ["engagements", slug, "plans"] as const,
  conflicts: (slug: string, status?: string) =>
    ["engagements", slug, "conflicts", { status: status ?? null }] as const,
  orchestrationDecisions: (slug: string) =>
    ["engagements", slug, "orchestration-decisions"] as const,
  messageInbox: (slug: string, status?: string) =>
    ["engagements", slug, "message-inbox", { status: status ?? null }] as const,
  messageThread: (slug: string, messageId: string) =>
    ["engagements", slug, "message-thread", messageId] as const,
  modelPolicy: (slug: string) =>
    ["engagements", slug, "model-policy"] as const,
  providerDefaults: (
    options: { engagement?: string; task?: string } = {},
  ) =>
    [
      "provider-defaults",
      {
        engagement: options.engagement ?? null,
        task: options.task ?? null,
      },
    ] as const,
  providerRoutes: ["provider-routes"] as const,
  providerHealth: (filters: { provider?: string; status?: string } = {}) =>
    [
      "provider-health",
      { provider: filters.provider ?? null, status: filters.status ?? null },
    ] as const,
  secretCredentials: (slug: string) =>
    ["engagements", slug, "secret-credentials"] as const,
  secretAccessAudits: (slug: string) =>
    ["engagements", slug, "secret-access-audits"] as const,
};

export function useSession() {
  return useQuery({
    queryKey: queryKeys.session,
    queryFn: metisApi.getSession,
  });
}

export function useLogin() {
  const client = useQueryClient();
  return useMutation({
    mutationFn: (input: LoginInput) => metisApi.login(input),
    onSuccess: (session) => {
      client.setQueryData(queryKeys.session, session);
    },
  });
}

export function useLogout() {
  const client = useQueryClient();
  return useMutation({
    mutationFn: () => metisApi.logout(),
    onSuccess: () => {
      client.removeQueries({
        predicate: (query) => query.queryKey[0] !== "session",
      });
      client.setQueryData(queryKeys.session, {
        authenticated: false,
        user: null,
      });
    },
  });
}

export function useHealth() {
  return useQuery({
    queryKey: queryKeys.health,
    queryFn: metisApi.getHealth,
    refetchInterval: 30_000,
  });
}

export function useEngagements(page = 1) {
  return useQuery({
    queryKey: queryKeys.engagementList(page),
    queryFn: () => metisApi.listEngagements(page),
  });
}

export function useEngagement(slug: string) {
  return useQuery({
    queryKey: queryKeys.engagement(slug),
    queryFn: () => metisApi.getEngagement(slug),
    enabled: Boolean(slug),
  });
}

export function useScopeRules(slug: string, page = 1) {
  return useQuery({
    queryKey: queryKeys.scopeRulePage(slug, page),
    queryFn: () => metisApi.listScopeRules(slug, page),
    enabled: Boolean(slug),
  });
}

export function useReconExpansion(slug: string) {
  return useQuery({
    queryKey: queryKeys.reconExpansion(slug),
    queryFn: () => metisApi.getReconExpansion(slug),
    enabled: Boolean(slug),
  });
}

export function useAssessmentCoverage(slug: string) {
  return useQuery({
    queryKey: queryKeys.assessmentCoverage(slug),
    queryFn: () => metisApi.getAssessmentCoverage(slug),
    enabled: Boolean(slug),
  });
}

export function useAuditEvents(slug: string) {
  return useQuery({
    queryKey: queryKeys.auditEvents(slug),
    queryFn: () => metisApi.listAuditEvents(slug),
    enabled: Boolean(slug),
  });
}

export function useEvents(slug: string, after?: string) {
  return useQuery({
    queryKey: queryKeys.events(slug, after),
    queryFn: () => metisApi.listEvents(slug, { after }),
    enabled: Boolean(slug),
  });
}

export function useTasks(slug: string, status?: TaskStatus) {
  return useQuery({
    queryKey: queryKeys.tasks(slug, status),
    queryFn: () => metisApi.listTasks(slug, { status }),
    enabled: Boolean(slug),
  });
}

export function useTask(slug: string, taskId: string) {
  return useQuery({
    queryKey: queryKeys.task(slug, taskId),
    queryFn: () => metisApi.getTask(slug, taskId),
    enabled: Boolean(slug && taskId),
  });
}

export function useEvidence(
  slug: string,
  options: {
    target_id?: string;
    finding_id?: string;
    classification?: string;
    redaction_status?: string;
    scan_status?: string;
    requires_review?: boolean;
  } = {},
) {
  return useQuery({
    queryKey: [
      ...queryKeys.evidence(slug),
      {
        target_id: options.target_id ?? null,
        finding_id: options.finding_id ?? null,
        classification: options.classification ?? null,
        redaction_status: options.redaction_status ?? null,
        scan_status: options.scan_status ?? null,
        requires_review: options.requires_review ?? null,
      },
    ],
    queryFn: () => metisApi.listEvidence(slug, options),
    enabled: Boolean(slug),
  });
}

export function useEvidenceContent(
  slug: string,
  evidenceId: string,
  options: { original?: boolean; reason?: string } = {},
) {
  return useQuery({
    queryKey: [
      ...queryKeys.evidenceContent(slug, evidenceId),
      { original: options.original ?? false, reason: options.reason ?? "" },
    ],
    queryFn: () => metisApi.getEvidenceContent(slug, evidenceId, options),
    enabled: Boolean(slug && evidenceId) && (!options.original || Boolean(options.reason)),
  });
}

export function useCreateEngagement() {
  const client = useQueryClient();
  return useMutation({
    mutationFn: (input: CreateEngagementInput) =>
      metisApi.createEngagement(input),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: queryKeys.engagements });
    },
  });
}

export function useUpdateEngagement(slug: string) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: (input: UpdateEngagementInput) =>
      metisApi.updateEngagement(slug, input),
    onSuccess: (engagement) => {
      client.setQueryData(queryKeys.engagement(slug), engagement);
      void client.invalidateQueries({ queryKey: queryKeys.engagements });
      void client.invalidateQueries({ queryKey: queryKeys.auditEvents(slug) });
      void client.invalidateQueries({ queryKey: queryKeys.events(slug) });
    },
  });
}

export function useExecutionStatus(slug: string) {
  return useQuery({
    queryKey: queryKeys.executionStatus(slug),
    queryFn: () => metisApi.getExecutionStatus(slug),
    enabled: Boolean(slug),
    refetchInterval: 10_000,
  });
}

export function useStopExecution(slug: string) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: (reason: string) => metisApi.stopExecution(slug, reason),
    onSuccess: (status) => {
      client.setQueryData(queryKeys.executionStatus(slug), status);
      void client.invalidateQueries({ queryKey: queryKeys.engagement(slug) });
      void client.invalidateQueries({ queryKey: queryKeys.engagements });
      void client.invalidateQueries({ queryKey: queryKeys.auditEvents(slug) });
      void client.invalidateQueries({ queryKey: queryKeys.events(slug) });
      void client.invalidateQueries({ queryKey: ["engagements", slug, "tasks"] });
      void client.invalidateQueries({ queryKey: ["engagements", slug, "agent-runs"] });
    },
  });
}

export function useResumeExecution(slug: string) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: (rationale: string) => metisApi.resumeExecution(slug, rationale),
    onSuccess: (status) => {
      client.setQueryData(queryKeys.executionStatus(slug), status);
      void client.invalidateQueries({ queryKey: queryKeys.engagement(slug) });
      void client.invalidateQueries({ queryKey: queryKeys.engagements });
      void client.invalidateQueries({ queryKey: queryKeys.auditEvents(slug) });
      void client.invalidateQueries({ queryKey: queryKeys.events(slug) });
      void client.invalidateQueries({ queryKey: ["engagements", slug, "tasks"] });
      void client.invalidateQueries({ queryKey: ["engagements", slug, "agent-runs"] });
    },
  });
}

export function useArchiveEngagement() {
  const client = useQueryClient();
  return useMutation({
    mutationFn: (slug: string) => metisApi.archiveEngagement(slug),
    onSuccess: (_result, slug) => {
      void client.invalidateQueries({ queryKey: queryKeys.engagement(slug) });
      void client.invalidateQueries({ queryKey: queryKeys.engagements });
      void client.invalidateQueries({ queryKey: queryKeys.auditEvents(slug) });
      void client.invalidateQueries({ queryKey: queryKeys.events(slug) });
    },
  });
}

export function usePermanentlyDeleteEngagement() {
  const client = useQueryClient();
  return useMutation({
    mutationFn: ({
      slug,
      confirmationSlug,
    }: {
      slug: string;
      confirmationSlug: string;
    }) => metisApi.permanentlyDeleteEngagement(slug, confirmationSlug),
    onSuccess: (_result, { slug }) => {
      client.removeQueries({ queryKey: queryKeys.engagement(slug) });
      void client.invalidateQueries({ queryKey: queryKeys.engagements });
    },
  });
}

export function useCreateScopeRule(slug: string) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: (input: ScopeRuleInput) => metisApi.createScopeRule(slug, input),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: queryKeys.scopeRules(slug) });
      void client.invalidateQueries({ queryKey: queryKeys.engagement(slug) });
      void client.invalidateQueries({ queryKey: queryKeys.reconExpansion(slug) });
      void client.invalidateQueries({ queryKey: queryKeys.auditEvents(slug) });
      void client.invalidateQueries({ queryKey: queryKeys.events(slug) });
    },
  });
}

export function useUpdateScopeRule(slug: string) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: ({
      ruleId,
      input,
    }: {
      ruleId: string;
      input: Partial<ScopeRuleInput>;
    }) => metisApi.updateScopeRule(slug, ruleId, input),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: queryKeys.scopeRules(slug) });
      void client.invalidateQueries({ queryKey: queryKeys.engagement(slug) });
      void client.invalidateQueries({ queryKey: queryKeys.reconExpansion(slug) });
      void client.invalidateQueries({ queryKey: queryKeys.auditEvents(slug) });
      void client.invalidateQueries({ queryKey: queryKeys.events(slug) });
    },
  });
}

export function useDeleteScopeRule(slug: string) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: (ruleId: string) => metisApi.deleteScopeRule(slug, ruleId),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: queryKeys.scopeRules(slug) });
      void client.invalidateQueries({ queryKey: queryKeys.engagement(slug) });
      void client.invalidateQueries({ queryKey: queryKeys.reconExpansion(slug) });
      void client.invalidateQueries({ queryKey: queryKeys.auditEvents(slug) });
      void client.invalidateQueries({ queryKey: queryKeys.events(slug) });
    },
  });
}

export function useCreateTask(slug: string) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: (input: TaskCreateInput) => metisApi.createTask(slug, input),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: queryKeys.tasks(slug) });
      void client.invalidateQueries({ queryKey: queryKeys.events(slug) });
      void client.invalidateQueries({ queryKey: queryKeys.auditEvents(slug) });
    },
  });
}

export function useUpdateTask(slug: string, taskId: string) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: (input: TaskUpdateInput) =>
      metisApi.updateTask(slug, taskId, input),
    onSuccess: (task) => {
      client.setQueryData(queryKeys.task(slug, taskId), task);
      void client.invalidateQueries({ queryKey: queryKeys.tasks(slug) });
      void client.invalidateQueries({ queryKey: queryKeys.events(slug) });
      void client.invalidateQueries({ queryKey: queryKeys.auditEvents(slug) });
      void client.invalidateQueries({ queryKey: queryKeys.task(slug, taskId) });
    },
  });
}

export function useRerunTask(slug: string) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: ({
      taskId,
      rationale = "",
    }: {
      taskId: string;
      rationale?: string;
    }) => metisApi.rerunTask(slug, taskId, rationale),
    onSuccess: (task, { taskId }) => {
      client.setQueryData(queryKeys.task(slug, taskId), task);
      void client.invalidateQueries({ queryKey: queryKeys.tasks(slug) });
      void client.invalidateQueries({ queryKey: queryKeys.events(slug) });
      void client.invalidateQueries({ queryKey: queryKeys.auditEvents(slug) });
      void client.invalidateQueries({ queryKey: queryKeys.task(slug, taskId) });
    },
  });
}

export function useCreateEvidence(slug: string) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: (input: EvidenceCreateInput) =>
      metisApi.createEvidence(slug, input),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: queryKeys.evidence(slug) });
      void client.invalidateQueries({ queryKey: queryKeys.events(slug) });
      void client.invalidateQueries({ queryKey: queryKeys.auditEvents(slug) });
    },
  });
}

export function useVerifyEvidence(slug: string) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: (evidenceId: string) =>
      metisApi.verifyEvidence(slug, evidenceId),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: queryKeys.evidence(slug) });
    },
  });
}

function invalidateEvidenceQueries(
  client: ReturnType<typeof useQueryClient>,
  slug: string,
) {
  void client.invalidateQueries({ queryKey: queryKeys.evidence(slug) });
  void client.invalidateQueries({ queryKey: queryKeys.evidenceFindings(slug) });
  void client.invalidateQueries({ queryKey: queryKeys.evidenceRetention(slug) });
  void client.invalidateQueries({ queryKey: queryKeys.evidenceLegalHolds(slug) });
  void client.invalidateQueries({ queryKey: queryKeys.events(slug) });
  void client.invalidateQueries({ queryKey: queryKeys.auditEvents(slug) });
}

export function useRedactEvidence(slug: string) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: ({ evidenceId, reason }: { evidenceId: string; reason?: string }) =>
      metisApi.redactEvidence(slug, evidenceId, reason),
    onSuccess: () => invalidateEvidenceQueries(client, slug),
  });
}

export function useReviewEvidence(slug: string) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: ({
      evidenceId,
      input,
    }: {
      evidenceId: string;
      input: { decision: string; rationale?: string };
    }) => metisApi.reviewEvidence(slug, evidenceId, input),
    onSuccess: () => invalidateEvidenceQueries(client, slug),
  });
}

export function useEvidenceFindings(
  slug: string,
  options: { status?: string; open?: boolean } = {},
) {
  return useQuery({
    queryKey: [...queryKeys.evidenceFindings(slug), options],
    queryFn: () => metisApi.listEvidenceFindings(slug, options),
    enabled: Boolean(slug) && Boolean(options.open || options.status),
  });
}

export function useReviewEvidenceFinding(slug: string) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: ({
      findingId,
      input,
    }: {
      findingId: string;
      input: { decision: string; rationale?: string };
    }) => metisApi.reviewEvidenceFinding(slug, findingId, input),
    onSuccess: () => invalidateEvidenceQueries(client, slug),
  });
}

export function usePurgeEvidence(slug: string) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: ({
      evidenceId,
      input,
    }: {
      evidenceId: string;
      input: { reason?: string; force?: boolean };
    }) => metisApi.purgeEvidence(slug, evidenceId, input),
    onSuccess: () => invalidateEvidenceQueries(client, slug),
  });
}

export function useEvidenceRetention(slug: string) {
  return useQuery({
    queryKey: queryKeys.evidenceRetention(slug),
    queryFn: () => metisApi.getEvidenceRetention(slug),
    enabled: Boolean(slug),
  });
}

export function useRunEvidenceRetention(slug: string) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: (dryRun: boolean) => metisApi.runEvidenceRetention(slug, dryRun),
    onSuccess: () => invalidateEvidenceQueries(client, slug),
  });
}

export function useEvidenceLegalHolds(slug: string) {
  return useQuery({
    queryKey: queryKeys.evidenceLegalHolds(slug),
    queryFn: () => metisApi.listEvidenceLegalHolds(slug),
    enabled: Boolean(slug),
  });
}

export function usePlaceEvidenceLegalHold(slug: string) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: (input: { artifact_id?: string; reason: string; reference?: string }) =>
      metisApi.placeEvidenceLegalHold(slug, input),
    onSuccess: () => invalidateEvidenceQueries(client, slug),
  });
}

export function useReleaseEvidenceLegalHold(slug: string) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: ({ holdId, reason }: { holdId: string; reason?: string }) =>
      metisApi.releaseEvidenceLegalHold(slug, holdId, reason),
    onSuccess: () => invalidateEvidenceQueries(client, slug),
  });
}

export function useTargets(slug: string) {
  return useQuery({
    queryKey: queryKeys.targets(slug),
    queryFn: () => metisApi.listTargets(slug),
    enabled: Boolean(slug),
  });
}

export function useEndpoints(slug: string, targetId?: string) {
  return useQuery({
    queryKey: [...queryKeys.endpoints(slug), { targetId: targetId ?? null }],
    queryFn: () => metisApi.listEndpoints(slug, targetId),
    enabled: Boolean(slug),
  });
}

export function useCreateTarget(slug: string) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: (input: TargetCreateInput) => metisApi.createTarget(slug, input),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: queryKeys.targets(slug) });
      void client.invalidateQueries({ queryKey: queryKeys.events(slug) });
      void client.invalidateQueries({ queryKey: queryKeys.auditEvents(slug) });
    },
  });
}

export function useCreateEndpoint(slug: string) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: (input: EndpointCreateInput) =>
      metisApi.createEndpoint(slug, input),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: queryKeys.endpoints(slug) });
      void client.invalidateQueries({ queryKey: queryKeys.targets(slug) });
      void client.invalidateQueries({ queryKey: queryKeys.events(slug) });
      void client.invalidateQueries({ queryKey: queryKeys.auditEvents(slug) });
    },
  });
}

export function useFindings(slug: string) {
  return useQuery({
    queryKey: queryKeys.findings(slug),
    queryFn: () => metisApi.listFindings(slug),
    enabled: Boolean(slug),
  });
}

export function useTraffic(
  slug: string,
  filters: TrafficFilters = {},
) {
  return useQuery({
    queryKey: [...queryKeys.traffic(slug), filters],
    queryFn: () => metisApi.listTraffic(slug, filters),
    enabled: Boolean(slug),
  });
}

export function useTrafficExchange(slug: string, exchangeId: string) {
  return useQuery({
    queryKey: queryKeys.trafficExchange(slug, exchangeId),
    queryFn: () => metisApi.getTrafficExchange(slug, exchangeId),
    enabled: Boolean(slug && exchangeId),
  });
}

export function useBindTrafficExchange(slug: string) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: ({
      exchangeId,
      input,
    }: {
      exchangeId: string;
      input: TrafficBindInput;
    }) => metisApi.bindTrafficExchange(slug, exchangeId, input),
    onSuccess: (_binding, variables) => {
      void client.invalidateQueries({ queryKey: queryKeys.traffic(slug) });
      void client.invalidateQueries({
        queryKey: queryKeys.trafficExchange(slug, variables.exchangeId),
      });
      void client.invalidateQueries({ queryKey: queryKeys.auditEvents(slug) });
      void client.invalidateQueries({ queryKey: queryKeys.events(slug) });
      void client.invalidateQueries({ queryKey: queryKeys.findings(slug) });
    },
  });
}

export function useUnbindTrafficExchange(slug: string) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: ({
      exchangeId,
      findingId,
    }: {
      exchangeId: string;
      findingId: string;
    }) => metisApi.unbindTrafficExchange(slug, exchangeId, findingId),
    onSuccess: (_result, variables) => {
      void client.invalidateQueries({ queryKey: queryKeys.traffic(slug) });
      void client.invalidateQueries({
        queryKey: queryKeys.trafficExchange(slug, variables.exchangeId),
      });
      void client.invalidateQueries({ queryKey: queryKeys.auditEvents(slug) });
      void client.invalidateQueries({ queryKey: queryKeys.events(slug) });
      void client.invalidateQueries({ queryKey: queryKeys.findings(slug) });
    },
  });
}

export function useCreateFinding(slug: string) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: (input: FindingCreateInput) =>
      metisApi.createFinding(slug, input),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: queryKeys.findings(slug) });
      void client.invalidateQueries({ queryKey: queryKeys.events(slug) });
      void client.invalidateQueries({ queryKey: queryKeys.auditEvents(slug) });
    },
  });
}

export function useTransitionFinding(slug: string) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: ({
      findingId,
      input,
    }: {
      findingId: string;
      input: FindingTransitionInput;
    }) => metisApi.transitionFinding(slug, findingId, input),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: queryKeys.findings(slug) });
      void client.invalidateQueries({ queryKey: queryKeys.events(slug) });
      void client.invalidateQueries({ queryKey: queryKeys.auditEvents(slug) });
    },
  });
}

export function useCreateFindingChallenge(slug: string) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: ({
      findingId,
      input,
    }: {
      findingId: string;
      input: { message: string; kind?: string; agent_name?: string };
    }) => metisApi.createFindingChallenge(slug, findingId, input),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: queryKeys.findings(slug) });
      void client.invalidateQueries({ queryKey: queryKeys.events(slug) });
      void client.invalidateQueries({ queryKey: queryKeys.auditEvents(slug) });
    },
  });
}

export function useResolveFindingChallenge(slug: string) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: ({
      findingId,
      challengeId,
      input,
    }: {
      findingId: string;
      challengeId: string;
      input: { resolution: string; status?: string };
    }) => metisApi.resolveFindingChallenge(slug, findingId, challengeId, input),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: queryKeys.findings(slug) });
      void client.invalidateQueries({ queryKey: queryKeys.events(slug) });
      void client.invalidateQueries({ queryKey: queryKeys.auditEvents(slug) });
    },
  });
}

export function useApprovals(slug: string) {
  return useQuery({
    queryKey: queryKeys.approvals(slug),
    queryFn: () => metisApi.listApprovals(slug),
    enabled: Boolean(slug),
  });
}

export function useCreateApproval(slug: string) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: (input: ApprovalCreateInput) =>
      metisApi.createApproval(slug, input),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: queryKeys.approvals(slug) });
      void client.invalidateQueries({ queryKey: queryKeys.tasks(slug) });
      void client.invalidateQueries({ queryKey: queryKeys.events(slug) });
      void client.invalidateQueries({ queryKey: queryKeys.auditEvents(slug) });
    },
  });
}

export function useDecideApproval(slug: string) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: ({
      approvalId,
      input,
    }: {
      approvalId: string;
      input: { decision: "APPROVED" | "DENIED"; rationale?: string };
    }) => metisApi.decideApproval(slug, approvalId, input),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: queryKeys.approvals(slug) });
      void client.invalidateQueries({ queryKey: queryKeys.tasks(slug) });
      void client.invalidateQueries({ queryKey: queryKeys.events(slug) });
      void client.invalidateQueries({ queryKey: queryKeys.reconExpansion(slug) });
      void client.invalidateQueries({ queryKey: queryKeys.auditEvents(slug) });
    },
  });
}

export function useCancelApproval(slug: string) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: (approvalId: string) => metisApi.cancelApproval(slug, approvalId),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: queryKeys.approvals(slug) });
      void client.invalidateQueries({ queryKey: queryKeys.tasks(slug) });
      void client.invalidateQueries({ queryKey: queryKeys.events(slug) });
      void client.invalidateQueries({ queryKey: queryKeys.reconExpansion(slug) });
      void client.invalidateQueries({ queryKey: queryKeys.auditEvents(slug) });
    },
  });
}

// ---------------------------------------------------------------------------
// Reports
// ---------------------------------------------------------------------------

export function useReports(slug: string) {
  return useQuery({
    queryKey: queryKeys.reports(slug),
    queryFn: () => metisApi.listReports(slug),
    enabled: Boolean(slug),
  });
}

export function useReportEvidenceReadiness(slug: string) {
  return useQuery({
    queryKey: [...queryKeys.reports(slug), "evidence-readiness"],
    queryFn: () => metisApi.getReportEvidenceReadiness(slug),
    enabled: Boolean(slug),
  });
}

export function usePrepareReportEvidence(slug: string) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: (artifactIds?: string[]) =>
      metisApi.prepareReportEvidence(slug, artifactIds),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: queryKeys.reports(slug) });
      void client.invalidateQueries({ queryKey: queryKeys.evidence(slug) });
      void client.invalidateQueries({ queryKey: queryKeys.events(slug) });
      void client.invalidateQueries({ queryKey: queryKeys.auditEvents(slug) });
    },
  });
}

export function useCreateReport(slug: string) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: (input: ReportCreateInput) => metisApi.createReport(slug, input),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: queryKeys.reports(slug) });
      void client.invalidateQueries({ queryKey: queryKeys.events(slug) });
      void client.invalidateQueries({ queryKey: queryKeys.auditEvents(slug) });
    },
  });
}

function invalidateReportQueries(
  client: ReturnType<typeof useQueryClient>,
  slug: string,
) {
  void client.invalidateQueries({ queryKey: queryKeys.reports(slug) });
  void client.invalidateQueries({ queryKey: queryKeys.events(slug) });
  void client.invalidateQueries({ queryKey: queryKeys.auditEvents(slug) });
}

export function useSubmitReportForReview(slug: string) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: ({
      reportId,
      input,
    }: {
      reportId: string;
      input: ReportRationaleInput;
    }) => metisApi.submitReportForReview(slug, reportId, input),
    onSuccess: () => invalidateReportQueries(client, slug),
  });
}

export function useReviewReport(slug: string) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: ({
      reportId,
      input,
    }: {
      reportId: string;
      input: ReportReviewInput;
    }) => metisApi.reviewReport(slug, reportId, input),
    onSuccess: () => invalidateReportQueries(client, slug),
  });
}

export function useReleaseReport(slug: string) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: ({
      reportId,
      input,
    }: {
      reportId: string;
      input: ReportRationaleInput;
    }) => metisApi.releaseReport(slug, reportId, input),
    onSuccess: () => invalidateReportQueries(client, slug),
  });
}

export function useRegenerateReport(slug: string) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: (reportId: string) => metisApi.regenerateReport(slug, reportId),
    onSuccess: () => {
      invalidateReportQueries(client, slug);
      void client.invalidateQueries({ queryKey: queryKeys.events(slug) });
    },
  });
}

export function useReportDiff(slug: string, reportId: string | null) {
  return useQuery({
    queryKey: [...queryKeys.reports(slug), "diff", reportId],
    queryFn: () => metisApi.getReportDiff(slug, reportId ?? ""),
    enabled: Boolean(slug && reportId),
  });
}

// ---------------------------------------------------------------------------
// Knowledge proposals
// ---------------------------------------------------------------------------

export function useKnowledgeProposals(slug: string) {
  return useQuery({
    queryKey: queryKeys.knowledgeProposals(slug),
    queryFn: () => metisApi.listKnowledgeProposals(slug),
    enabled: Boolean(slug),
  });
}

export function useCreateKnowledgeProposal(slug: string) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: (input: KnowledgeCreateInput) =>
      metisApi.createKnowledgeProposal(slug, input),
    onSuccess: () => invalidateKnowledgeQueries(client, slug),
  });
}

export function useReviewKnowledgeProposal(slug: string) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: ({
      proposalId,
      input,
    }: {
      proposalId: string;
      input: KnowledgeReviewInput;
    }) => metisApi.reviewKnowledgeProposal(slug, proposalId, input),
    onSuccess: () => invalidateKnowledgeQueries(client, slug),
  });
}

export function useSubmitKnowledgeProposal(slug: string) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: (proposalId: string) =>
      metisApi.submitKnowledgeProposal(slug, proposalId),
    onSuccess: () => invalidateKnowledgeQueries(client, slug),
  });
}

export function useKnowledgeEntries(filters: KnowledgeCatalogFilters = {}) {
  return useQuery({
    queryKey: queryKeys.knowledgeEntries(filters),
    queryFn: () => metisApi.listKnowledgeEntries(filters),
  });
}

export function useKnowledgeProposalDiff(slug: string, proposalId: string | null) {
  return useQuery({
    queryKey: [...queryKeys.knowledgeProposals(slug), "diff", proposalId],
    queryFn: () => metisApi.getKnowledgeProposalDiff(slug, proposalId ?? ""),
    enabled: Boolean(slug && proposalId),
  });
}

export function useKnowledgeReviewers(slug: string) {
  return useQuery({
    queryKey: [...queryKeys.knowledgeProposals(slug), "reviewers"],
    queryFn: () => metisApi.listKnowledgeReviewers(slug),
    enabled: Boolean(slug),
  });
}

function invalidateKnowledgeQueries(
  client: ReturnType<typeof useQueryClient>,
  slug: string,
) {
  void client.invalidateQueries({ queryKey: queryKeys.knowledgeProposals(slug) });
  void client.invalidateQueries({ queryKey: ["knowledge", "entries"] });
  void client.invalidateQueries({ queryKey: queryKeys.events(slug) });
  void client.invalidateQueries({ queryKey: queryKeys.auditEvents(slug) });
}

export function useAssignKnowledgeProposal(slug: string) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: ({
      proposalId,
      input,
    }: {
      proposalId: string;
      input: KnowledgeAssignInput;
    }) => metisApi.assignKnowledgeProposal(slug, proposalId, input),
    onSuccess: () => invalidateKnowledgeQueries(client, slug),
  });
}

export function useRetireKnowledgeProposal(slug: string) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: ({
      proposalId,
      input,
    }: {
      proposalId: string;
      input: KnowledgeRetireInput;
    }) => metisApi.retireKnowledgeProposal(slug, proposalId, input),
    onSuccess: () => invalidateKnowledgeQueries(client, slug),
  });
}

export function useRevalidateKnowledgeProposal(slug: string) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: ({
      proposalId,
      input,
    }: {
      proposalId: string;
      input: KnowledgeRevalidateInput;
    }) => metisApi.revalidateKnowledgeProposal(slug, proposalId, input),
    onSuccess: () => invalidateKnowledgeQueries(client, slug),
  });
}

export function useFlagKnowledgeRevalidationDue(slug: string) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: ({
      proposalId,
      input,
    }: {
      proposalId: string;
      input: { rationale?: string };
    }) => metisApi.flagKnowledgeProposalRevalidationDue(slug, proposalId, input),
    onSuccess: () => invalidateKnowledgeQueries(client, slug),
  });
}

// ---------------------------------------------------------------------------
// Agent run observability and budgets (#29)
// ---------------------------------------------------------------------------

export function useAgentRuns(
  slug: string,
  filters: { status?: string; task?: string; agent_role?: string } = {},
  options: { refetchInterval?: number | false } = {},
) {
  return useQuery({
    queryKey: queryKeys.agentRuns(slug, filters),
    queryFn: () => metisApi.listAgentRuns(slug, filters),
    enabled: Boolean(slug),
    refetchInterval: options.refetchInterval,
  });
}

export function useAgentRun(slug: string, runId: string) {
  return useQuery({
    queryKey: queryKeys.agentRun(slug, runId),
    queryFn: () => metisApi.getAgentRun(slug, runId),
    enabled: Boolean(slug && runId),
  });
}

export function useAgentObservability(slug: string) {
  return useQuery({
    queryKey: queryKeys.agentObservability(slug),
    queryFn: () => metisApi.getAgentObservability(slug),
    enabled: Boolean(slug),
  });
}

export function useAgentBudget(slug: string) {
  return useQuery({
    queryKey: queryKeys.agentBudget(slug),
    queryFn: () => metisApi.getAgentBudget(slug),
    enabled: Boolean(slug),
  });
}

function invalidateRunViews(
  client: ReturnType<typeof useQueryClient>,
  slug: string,
) {
  void client.invalidateQueries({ queryKey: ["engagements", slug, "agent-runs"] });
  void client.invalidateQueries({ queryKey: ["engagements", slug, "agent-run"] });
  void client.invalidateQueries({ queryKey: queryKeys.agentObservability(slug) });
  void client.invalidateQueries({ queryKey: queryKeys.agentBudget(slug) });
  void client.invalidateQueries({ queryKey: queryKeys.tasks(slug) });
  void client.invalidateQueries({ queryKey: queryKeys.events(slug) });
  void client.invalidateQueries({ queryKey: queryKeys.auditEvents(slug) });
}

export function useUpdateAgentBudget(slug: string) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: (input: BudgetUpdateInput) =>
      metisApi.updateAgentBudget(slug, input),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: queryKeys.agentBudget(slug) });
      void client.invalidateQueries({ queryKey: queryKeys.agentObservability(slug) });
      void client.invalidateQueries({ queryKey: queryKeys.events(slug) });
      void client.invalidateQueries({ queryKey: queryKeys.auditEvents(slug) });
    },
  });
}

export function useCancelAgentRun(slug: string) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: ({ runId, rationale = "" }: { runId: string; rationale?: string }) =>
      metisApi.cancelAgentRun(slug, runId, rationale),
    onSuccess: () => invalidateRunViews(client, slug),
  });
}

export function useRequeueAgentRun(slug: string) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: ({ runId, rationale = "" }: { runId: string; rationale?: string }) =>
      metisApi.requeueAgentRun(slug, runId, rationale),
    onSuccess: () => invalidateRunViews(client, slug),
  });
}

// ---------------------------------------------------------------------------
// Collaboration routing, plans, conflicts, and orchestration (#30)
// ---------------------------------------------------------------------------

export function useMessages(
  slug: string,
  filters: {
    message_type?: string;
    task?: string;
    recipient_role?: string;
    thread_id?: string;
  } = {},
) {
  return useQuery({
    queryKey: queryKeys.messages(slug, filters),
    queryFn: () => metisApi.listMessages(slug, filters),
    enabled: Boolean(slug),
  });
}

export function useCreateMessage(slug: string) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: (input: AgentMessageCreateInput) =>
      metisApi.createMessage(slug, input),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: ["engagements", slug, "messages"] });
      void client.invalidateQueries({ queryKey: ["engagements", slug, "message-routes"] });
    },
  });
}

export function useMessageRoutes(slug: string, status?: string) {
  return useQuery({
    queryKey: queryKeys.messageRoutes(slug, status),
    queryFn: () => metisApi.listMessageRoutes(slug, { status }),
    enabled: Boolean(slug),
  });
}

export function usePlans(slug: string) {
  return useQuery({
    queryKey: queryKeys.plans(slug),
    queryFn: () => metisApi.listPlans(slug),
    enabled: Boolean(slug),
  });
}

export function useCreatePlan(slug: string) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: (input: EngagementPlanCreateInput) =>
      metisApi.createPlan(slug, input),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: queryKeys.plans(slug) });
      void client.invalidateQueries({ queryKey: queryKeys.tasks(slug) });
      void client.invalidateQueries({ queryKey: queryKeys.events(slug) });
      void client.invalidateQueries({ queryKey: queryKeys.auditEvents(slug) });
    },
  });
}

export function useConflicts(slug: string, status?: string) {
  return useQuery({
    queryKey: queryKeys.conflicts(slug, status),
    queryFn: () => metisApi.listConflicts(slug, { status }),
    enabled: Boolean(slug),
  });
}

export function useResolveConflict(slug: string) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: ({
      conflictId,
      input,
    }: {
      conflictId: string;
      input: ConflictResolveInput;
    }) => metisApi.resolveConflict(slug, conflictId, input),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: ["engagements", slug, "conflicts"] });
      void client.invalidateQueries({ queryKey: queryKeys.approvals(slug) });
      void client.invalidateQueries({ queryKey: queryKeys.tasks(slug) });
      void client.invalidateQueries({ queryKey: queryKeys.events(slug) });
      void client.invalidateQueries({ queryKey: queryKeys.auditEvents(slug) });
    },
  });
}

export function useOrchestrationDecisions(slug: string) {
  return useQuery({
    queryKey: queryKeys.orchestrationDecisions(slug),
    queryFn: () => metisApi.listOrchestrationDecisions(slug),
    enabled: Boolean(slug),
  });
}

// ---------------------------------------------------------------------------
// Human-in-the-loop inbox (#27)
// ---------------------------------------------------------------------------

export function useMessageInbox(slug: string, status?: string) {
  return useQuery({
    queryKey: queryKeys.messageInbox(slug, status),
    queryFn: () => metisApi.listMessageInbox(slug, { status }),
    enabled: Boolean(slug),
  });
}

export function useMessageThread(slug: string, messageId: string) {
  return useQuery({
    queryKey: queryKeys.messageThread(slug, messageId),
    queryFn: () => metisApi.getMessageThread(slug, messageId),
    enabled: Boolean(slug && messageId),
  });
}

function invalidateInbox(client: ReturnType<typeof useQueryClient>, slug: string) {
  void client.invalidateQueries({ queryKey: ["engagements", slug, "message-inbox"] });
  void client.invalidateQueries({ queryKey: ["engagements", slug, "messages"] });
  void client.invalidateQueries({ queryKey: ["engagements", slug, "message-thread"] });
  void client.invalidateQueries({ queryKey: ["engagements", slug, "approvals"] });
  void client.invalidateQueries({ queryKey: ["engagements", slug, "audit-events"] });
  void client.invalidateQueries({ queryKey: ["engagements", slug, "events"] });
}

export function useReplyToMessage(slug: string) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: ({
      messageId,
      input,
    }: {
      messageId: string;
      input: AgentMessageReplyInput;
    }) => metisApi.replyToMessage(slug, messageId, input),
    onSuccess: () => invalidateInbox(client, slug),
  });
}

export function useMarkMessageRead(slug: string) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: ({ messageId, read }: { messageId: string; read: boolean }) =>
      read
        ? metisApi.markMessageRead(slug, messageId)
        : metisApi.markMessageUnread(slug, messageId),
    onSuccess: () => invalidateInbox(client, slug),
  });
}

// ---------------------------------------------------------------------------
// Provider routing and per-engagement model policy (#28)
// ---------------------------------------------------------------------------

export function useModelPolicy(slug: string) {
  return useQuery({
    queryKey: queryKeys.modelPolicy(slug),
    queryFn: () => metisApi.getModelPolicy(slug),
    enabled: Boolean(slug),
  });
}

export function useUpdateModelPolicy(slug: string) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: ({
      modelPolicy,
      rationale = "",
    }: {
      modelPolicy: ModelPolicy;
      rationale?: string;
    }) => metisApi.updateModelPolicy(slug, modelPolicy, rationale),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: queryKeys.modelPolicy(slug) });
      void client.invalidateQueries({ queryKey: queryKeys.engagement(slug) });
      void client.invalidateQueries({ queryKey: queryKeys.auditEvents(slug) });
      void client.invalidateQueries({ queryKey: queryKeys.events(slug) });
    },
  });
}

export function useProviderDefaults(
  options: { engagement?: string; task?: string } = {},
) {
  return useQuery({
    queryKey: queryKeys.providerDefaults(options),
    queryFn: () => metisApi.getProviderDefaults(options),
  });
}

export function useUpdateProviderDefaults() {
  const client = useQueryClient();
  return useMutation({
    mutationFn: (input: ProviderDefaultsUpdateInput) =>
      metisApi.updateProviderDefaults(input),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: ["provider-defaults"] });
    },
  });
}

export function useProviderRoutes() {
  return useQuery({
    queryKey: queryKeys.providerRoutes,
    queryFn: metisApi.listProviderRoutes,
  });
}

export function useCreateProviderRoute() {
  const client = useQueryClient();
  return useMutation({
    mutationFn: (input: ProviderRouteInput) =>
      metisApi.createProviderRoute(input),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: queryKeys.providerRoutes });
      void client.invalidateQueries({ queryKey: ["provider-health"] });
    },
  });
}

export function useUpdateProviderRoute() {
  const client = useQueryClient();
  return useMutation({
    mutationFn: ({
      routeId,
      input,
    }: {
      routeId: string;
      input: Partial<ProviderRouteInput>;
    }) => metisApi.updateProviderRoute(routeId, input),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: queryKeys.providerRoutes });
    },
  });
}

export function useDeleteProviderRoute() {
  const client = useQueryClient();
  return useMutation({
    mutationFn: (routeId: string) => metisApi.deleteProviderRoute(routeId),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: queryKeys.providerRoutes });
    },
  });
}

export function useProviderHealth(filters: { provider?: string; status?: string } = {}) {
  return useQuery({
    queryKey: queryKeys.providerHealth(filters),
    queryFn: () => metisApi.listProviderHealth(filters),
  });
}

// ---------------------------------------------------------------------------
// Secret manager credential references (#31)
// ---------------------------------------------------------------------------

export function useSecretCredentials(slug: string) {
  return useQuery({
    queryKey: queryKeys.secretCredentials(slug),
    queryFn: () => metisApi.listSecretCredentials(slug),
    enabled: Boolean(slug),
  });
}

export function useSecretAccessAudits(slug: string) {
  return useQuery({
    queryKey: queryKeys.secretAccessAudits(slug),
    queryFn: () => metisApi.listSecretAccessAudits(slug),
    enabled: Boolean(slug),
  });
}

export function useCreateSecretCredential(slug: string) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: (input: SecretCredentialInput) =>
      metisApi.createSecretCredential(slug, input),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: queryKeys.secretCredentials(slug) });
      void client.invalidateQueries({ queryKey: queryKeys.secretAccessAudits(slug) });
    },
  });
}

export function useValidateSecretCredential(slug: string) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: (credentialId: string) =>
      metisApi.validateSecretCredential(slug, credentialId),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: queryKeys.secretCredentials(slug) });
      void client.invalidateQueries({ queryKey: queryKeys.secretAccessAudits(slug) });
      void client.invalidateQueries({ queryKey: queryKeys.auditEvents(slug) });
    },
  });
}

export function useRotateSecretCredential(slug: string) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: ({
      credentialId,
      input,
    }: {
      credentialId: string;
      input: SecretCredentialRotateInput;
    }) => metisApi.rotateSecretCredential(slug, credentialId, input),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: queryKeys.secretCredentials(slug) });
      void client.invalidateQueries({ queryKey: queryKeys.secretAccessAudits(slug) });
      void client.invalidateQueries({ queryKey: queryKeys.auditEvents(slug) });
    },
  });
}

export function useRevokeSecretCredential(slug: string) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: ({ credentialId, rationale = "" }: { credentialId: string; rationale?: string }) =>
      metisApi.revokeSecretCredential(slug, credentialId, rationale),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: queryKeys.secretCredentials(slug) });
      void client.invalidateQueries({ queryKey: queryKeys.secretAccessAudits(slug) });
      void client.invalidateQueries({ queryKey: queryKeys.auditEvents(slug) });
    },
  });
}
