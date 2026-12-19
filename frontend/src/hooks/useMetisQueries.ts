import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import { metisApi } from "../services/metisApi";
import type {
  CreateEngagementInput,
  EvidenceCreateInput,
  LoginInput,
  ScopeRuleInput,
  TaskCreateInput,
  TaskStatus,
  TaskUpdateInput,
  UpdateEngagementInput,
} from "../types/api";

export const queryKeys = {
  session: ["session"] as const,
  health: ["health"] as const,
  engagements: ["engagements"] as const,
  engagementList: (page: number) => ["engagements", "list", { page }] as const,
  engagement: (slug: string) => ["engagements", "detail", slug] as const,
  scopeRules: (slug: string) => ["engagements", slug, "scope-rules"] as const,
  auditEvents: (slug: string) => ["engagements", slug, "audit-events"] as const,
  evidence: (slug: string) => ["engagements", slug, "evidence"] as const,
  events: (slug: string, after?: string) =>
    ["engagements", slug, "events", { after: after ?? null }] as const,
  tasks: (slug: string, status?: string) =>
    ["engagements", slug, "tasks", { status: status ?? null }] as const,
  task: (slug: string, taskId: string) =>
    ["engagements", slug, "task", taskId] as const,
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

export function useScopeRules(slug: string) {
  return useQuery({
    queryKey: queryKeys.scopeRules(slug),
    queryFn: () => metisApi.listScopeRules(slug),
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

export function useEvidence(slug: string) {
  return useQuery({
    queryKey: queryKeys.evidence(slug),
    queryFn: () => metisApi.listEvidence(slug),
    enabled: Boolean(slug),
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

export function useCreateScopeRule(slug: string) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: (input: ScopeRuleInput) => metisApi.createScopeRule(slug, input),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: queryKeys.scopeRules(slug) });
      void client.invalidateQueries({ queryKey: queryKeys.engagement(slug) });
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
