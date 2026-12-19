import { apiRequest, buildQuery } from "../lib/apiClient";
import type {
  AuditEvent,
  CollaborationEvent,
  CreateEngagementInput,
  Engagement,
  EvidenceArtifact,
  EvidenceCreateInput,
  EvidenceVerification,
  HealthStatus,
  LoginInput,
  PaginatedResponse,
  ScopeRule,
  ScopeRuleInput,
  SessionInfo,
  Task,
  TaskCreateInput,
  TaskStatus,
  TaskUpdateInput,
  UpdateEngagementInput,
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

  listEvidence: (slug: string, page?: number) =>
    apiRequest<PaginatedResponse<EvidenceArtifact>>(
      `${engagementPath(slug)}/evidence/${listParams(page)}`,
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

  downloadEvidenceContent: (slug: string, evidenceId: string) =>
    apiRequest<Blob>(
      `${engagementPath(slug)}/evidence/${encodeURIComponent(evidenceId)}/content/`,
      { responseType: "blob" },
    ),
};
