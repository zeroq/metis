export interface PaginatedResponse<T> {
  count: number;
  next: string | null;
  previous: string | null;
  results: T[];
}

export interface HealthStatus {
  status: string;
  service: string;
}

export interface SessionUser {
  id: number;
  username: string;
  email: string;
  first_name: string;
  last_name: string;
  is_staff: boolean;
  is_superuser: boolean;
}

export interface SessionInfo {
  authenticated: boolean;
  user: SessionUser | null;
}

export interface LoginInput {
  username: string;
  password: string;
}

export type EngagementStatus =
  | "DRAFT"
  | "ACTIVE"
  | "PAUSED"
  | "COMPLETED"
  | "ARCHIVED";

export type ExecutionKind = "cli" | "mcp_stdio" | "mcp_http";

export interface ExecutionPolicy {
  allowed_kinds?: ExecutionKind[];
  max_timeout_seconds?: number;
  max_output_bytes?: number;
  max_arguments?: number;
  max_targets?: number;
  max_memory_mb?: number;
  max_cpus?: number;
  require_isolation?: boolean;
}

export interface Engagement {
  id: string;
  slug: string;
  name: string;
  description: string;
  status: EngagementStatus;
  allowed_tools: string[];
  execution_policy: ExecutionPolicy;
  git_commit_hash: string;
  created_by: string;
  created_at: string;
  updated_at: string;
}

export interface CreateEngagementInput {
  slug: string;
  name: string;
  description?: string;
  status?: EngagementStatus;
  allowed_tools?: string[];
  execution_policy?: ExecutionPolicy;
}

export type UpdateEngagementInput = Partial<
  Pick<
    Engagement,
    "name" | "description" | "status" | "allowed_tools" | "execution_policy"
  >
>;

export type RuleType = "ALLOW" | "EXCLUDE";
export type TargetKind = "DOMAIN" | "CIDR" | "URL_PREFIX";

export interface ScopeRule {
  id: string;
  rule_type: RuleType;
  target_kind: TargetKind;
  pattern: string;
  notes: string;
  added_by: string | null;
  created_at: string;
}

export interface ScopeRuleInput {
  rule_type?: RuleType;
  target_kind: TargetKind;
  pattern: string;
  notes?: string;
}

export interface AuditEvent {
  id: string;
  actor: string | null;
  action: string;
  target_type: string;
  target_id: string;
  summary: string;
  details: Record<string, unknown>;
  created_at: string;
  rationale: string;
  correlation_id: string | null;
}

export type ArtifactType =
  | "TOOL_OUTPUT"
  | "HTTP_RESPONSE"
  | "SCREENSHOT"
  | "LOG"
  | "POC"
  | "OTHER";

export type Classification = "PUBLIC" | "INTERNAL" | "SENSITIVE" | "RESTRICTED";

export type RedactionStatus =
  | "ORIGINAL"
  | "NOT_REQUIRED"
  | "PENDING"
  | "REDACTED";

export type CaptureSource = "HUMAN" | "TOOL" | "AGENT" | "SYSTEM";

export interface EvidenceArtifact {
  id: string;
  artifact_type: ArtifactType;
  media_type: string;
  storage_ref: string;
  sha256: string;
  size_bytes: number;
  classification: Classification;
  redaction_status: RedactionStatus;
  provenance: Record<string, unknown>;
  captured_by: string | null;
  capture_source: CaptureSource;
  tool_invocation: string | null;
  tool_id: string;
  tool_version: string;
  agent_run_id: string | null;
  task_id: string | null;
  finding_id: string | null;
  endpoint_id: string | null;
  derived_from: string | null;
  derivation_reason: string;
  created_at: string;
  last_verified_at: string | null;
}

export interface EvidenceCreateInput {
  text?: string;
  content_base64?: string;
  media_type?: string;
  artifact_type?: ArtifactType;
  classification?: Classification;
  redaction_status?: RedactionStatus;
  provenance?: Record<string, unknown>;
  agent_run_id?: string | null;
  task_id?: string | null;
  finding_id?: string | null;
  endpoint_id?: string | null;
  derived_from?: string | null;
  derivation_reason?: string;
}

export interface CollaborationEvent {
  id: string;
  event_type: string;
  schema_version: number;
  actor: string | null;
  payload: Record<string, unknown>;
  correlation_id: string | null;
  task_id: string | null;
  finding_id: string | null;
  agent_run_id: string | null;
  created_at: string;
}

export type TaskStatus =
  | "QUEUED"
  | "CLAIMED"
  | "RUNNING"
  | "WAITING_FOR_INPUT"
  | "WAITING_FOR_APPROVAL"
  | "COMPLETED"
  | "FAILED"
  | "CANCELLED";

export type TaskPriority = "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";

export interface Task {
  id: string;
  title: string;
  description: string;
  status: TaskStatus;
  priority: TaskPriority;
  owner: string | null;
  assigned_agent: string;
  scope: string;
  depends_on: string[];
  created_by: string | null;
  created_at: string;
  updated_at: string;
}

export interface TaskCreateInput {
  title: string;
  description?: string;
  priority?: TaskPriority;
  owner?: string | null;
  assigned_agent?: string;
  scope?: string;
  depends_on?: string[];
}

export interface TaskUpdateInput {
  title?: string;
  description?: string;
  priority?: TaskPriority;
  owner?: string | null;
  assigned_agent?: string;
  scope?: string;
  depends_on?: string[];
  status?: TaskStatus;
  rationale?: string;
}

export interface EvidenceVerification {
  valid: boolean;
  expected_sha256: string;
  actual_sha256: string | null;
  expected_size: number;
  actual_size: number | null;
  reason: string;
  checked_at: string;
  last_verified_at: string | null;
}
