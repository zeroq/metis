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

export interface AutonomyPolicy {
  mode?: "AUTONOMOUS" | "SUPERVISED";
  require_activation_approval?: boolean;
  require_scope_expansion_approval?: boolean;
  require_intrusive_action_approval?: boolean;
  approval_required_tools?: string[];
  require_report_release_approval?: boolean;
  attention_required_for_questions?: boolean;
  approval_ttl_seconds?: number;
  attention_ttl_seconds?: number;
}

export interface Engagement {
  id: string;
  slug: string;
  name: string;
  description: string;
  status: EngagementStatus;
  allowed_tools: string[];
  execution_policy: ExecutionPolicy;
  autonomy_policy: AutonomyPolicy;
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
  autonomy_policy?: AutonomyPolicy;
}

export type UpdateEngagementInput = Partial<
  Pick<
    Engagement,
    | "name"
    | "description"
    | "status"
    | "allowed_tools"
    | "execution_policy"
    | "autonomy_policy"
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
  target_id: string | null;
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
  target_id?: string | null;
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
  provider: string;
  model: string;
  scope: string;
  metadata?: Record<string, unknown>;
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
  provider?: string;
  model?: string;
  scope?: string;
  depends_on?: string[];
}

export interface TaskUpdateInput {
  title?: string;
  description?: string;
  priority?: TaskPriority;
  owner?: string | null;
  assigned_agent?: string;
  provider?: string;
  model?: string;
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

export type DiscoveredTargetKind = "DOMAIN" | "IP" | "CIDR" | "URL";
export type ValidationStatus =
  | "UNVALIDATED"
  | "CANDIDATE"
  | "VALIDATED"
  | "REJECTED";

export interface ProvenanceEntry {
  source: string;
  actor: string | null;
  task_id: string | null;
  agent_run_id: string | null;
  discovered_at: string;
  details?: Record<string, unknown>;
}

export interface Target {
  id: string;
  kind: DiscoveredTargetKind;
  identifier: string;
  name: string;
  description: string;
  metadata: Record<string, unknown>;
  discovery_source: string;
  discovered_by: string | null;
  confidence: "LOW" | "MEDIUM" | "HIGH";
  validation_status: ValidationStatus;
  provenance: ProvenanceEntry[];
  source_task_id: string | null;
  source_agent_run_id: string | null;
  task_ids: string[];
  finding_ids: string[];
  evidence_ids: string[];
  endpoint_count: number;
  first_seen_at: string;
  last_seen_at: string;
  created_at: string;
  updated_at: string;
}

export interface TargetCreateInput {
  kind: DiscoveredTargetKind;
  identifier: string;
  name?: string;
  description?: string;
  metadata?: Record<string, unknown>;
  discovery_source?: string;
  confidence?: "LOW" | "MEDIUM" | "HIGH";
  validation_status?: ValidationStatus;
  task_ids?: string[];
}

export interface Endpoint {
  id: string;
  target_id: string;
  method: string;
  scheme: string;
  host: string;
  port: number | null;
  path: string;
  url: string;
  auth_context: string;
  parameters: Record<string, unknown>;
  parameter_shape: string[];
  behavior: string;
  request_ref: string;
  response_ref: string;
  technology_hints: string[];
  confidence: "LOW" | "MEDIUM" | "HIGH";
  validation_status: ValidationStatus;
  normalized_key: string;
  discovery_source: string;
  discovered_by: string | null;
  provenance: ProvenanceEntry[];
  metadata: Record<string, unknown>;
  source_task_id: string | null;
  source_agent_run_id: string | null;
  task_ids: string[];
  finding_ids: string[];
  evidence_ids: string[];
  first_seen_at: string;
  last_seen_at: string;
  created_at: string;
  updated_at: string;
}

export interface EndpointCreateInput {
  target_id: string;
  method?: string;
  scheme?: string;
  host?: string;
  port?: number | null;
  path?: string;
  auth_context?: string;
  parameters?: Record<string, unknown>;
  behavior?: string;
  technology_hints?: string[];
  confidence?: "LOW" | "MEDIUM" | "HIGH";
  validation_status?: ValidationStatus;
  source_task_id?: string;
  source_agent_run_id?: string;
}

export type FindingSeverity = "INFO" | "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
export type FindingConfidence = "LOW" | "MEDIUM" | "HIGH";
export type FindingStatus =
  | "NEW"
  | "TRIAGE"
  | "NEEDS_EVIDENCE"
  | "VALIDATING"
  | "CONFIRMED"
  | "FALSE_POSITIVE"
  | "INCONCLUSIVE"
  | "DUPLICATE"
  | "NEEDS_HUMAN_REVIEW"
  | "ACCEPTED_RISK"
  | "CLOSED";

export interface FindingTransition {
  id: string;
  from_status: string;
  to_status: FindingStatus;
  actor: string;
  rationale: string;
  metadata: Record<string, unknown>;
  created_at: string;
}

export interface FindingChallenge {
  id: string;
  finding_id: string;
  kind: "CHALLENGE" | "EVIDENCE_REQUEST";
  message: string;
  status: "OPEN" | "RESOLVED" | "REJECTED";
  raised_by: string;
  raised_by_agent_run_id: string | null;
  resolution: string;
  resolved_by: string;
  resolved_at: string | null;
  created_at: string;
}

export interface Finding {
  id: string;
  title: string;
  description: string;
  severity: FindingSeverity;
  confidence: FindingConfidence;
  status: FindingStatus;
  target_id: string | null;
  endpoint_id: string | null;
  reported_by: string;
  reported_by_agent_run_id: string | null;
  validation_rationale: string;
  reviewed_by: string | null;
  reviewed_at: string | null;
  duplicate_of_id: string | null;
  duplicate_ids: string[];
  task_ids: string[];
  evidence_ids: string[];
  metadata: Record<string, unknown>;
  transitions: FindingTransition[];
  challenges: FindingChallenge[];
  created_at: string;
  updated_at: string;
}

export interface FindingCreateInput {
  title: string;
  description?: string;
  severity?: FindingSeverity;
  confidence?: FindingConfidence;
  target_id?: string | null;
  endpoint_id?: string | null;
  task_ids?: string[];
  duplicate_of_id?: string | null;
  validation_rationale?: string;
  metadata?: Record<string, unknown>;
}

export interface FindingTransitionInput {
  status: FindingStatus;
  rationale?: string;
  duplicate_of_id?: string | null;
}

export type ApprovalStatus =
  | "PENDING"
  | "APPROVED"
  | "DENIED"
  | "EXPIRED"
  | "CANCELLED";

export interface ApprovalDecision {
  id: string;
  decision: "APPROVED" | "DENIED";
  actor: string;
  rationale: string;
  constraints: Record<string, unknown>;
  created_at: string;
}

export interface ApprovalRequest {
  id: string;
  status: ApprovalStatus;
  action_type: string;
  tool_id: string;
  tool_version: string;
  targets: string[];
  action: Record<string, unknown>;
  action_fingerprint: string;
  rationale: string;
  expected_impact: string;
  constraints: Record<string, unknown>;
  task_id: string | null;
  agent_run_id: string | null;
  requested_by: string;
  provenance: Record<string, unknown>;
  expires_at: string;
  decided_at: string | null;
  decision: ApprovalDecision | null;
  created_at: string;
  updated_at: string;
}

export interface ApprovalCreateInput {
  action_type?: string;
  tool_id?: string;
  tool_version?: string;
  targets?: string[];
  args?: string[];
  mcp_tool_name?: string;
  mcp_arguments?: Record<string, unknown>;
  rationale: string;
  expected_impact?: string;
  constraints?: Record<string, unknown>;
  task_id?: string | null;
  agent_run_id?: string | null;
  expires_at?: string | null;
}

export type ReportTemplate = "TECHNICAL" | "EXECUTIVE";

export interface Report {
  id: string;
  engagement: string;
  title: string;
  template: ReportTemplate;
  template_name: string;
  status: string;
  status_name: string;
  generated_by: string;
  git_commit_hash: string;
  git_path: string;
  manifest_path: string;
  sha256: string;
  manifest_sha256: string;
  finding_count: number;
  evidence_count: number;
  source_hash: string;
  metadata: Record<string, unknown>;
  created_at: string;
}

export interface ReportListItem {
  id: string;
  title: string;
  template: ReportTemplate;
  template_name: string;
  status: string;
  status_name: string;
  generated_by: string;
  finding_count: number;
  evidence_count: number;
  source_hash: string;
  sha256: string;
  manifest_sha256: string;
  git_commit_hash: string;
  git_path: string;
  manifest_path: string;
  created_at: string;
}

export interface ReportCreateInput {
  title?: string;
  template?: ReportTemplate;
}

export type KnowledgeCategory =
  | "vulnerability-pattern"
  | "testing-methodology"
  | "technology"
  | "payload-knowledge"
  | "lesson-learned";

export interface KnowledgeProvenance {
  source: string;
  engagement_slug?: string;
  finding_ids: string[];
  curated_by: string;
  curated_at: string;
}

export interface KnowledgeEntry {
  id: string;
  version: string;
  title: string;
  category: KnowledgeCategory;
  summary: string;
  content: string;
  tags: string[];
  safety_notes: string[];
  provenance: KnowledgeProvenance;
  path: string;
  commit_hash: string;
}

export interface KnowledgeProposal {
  id: string;
  engagement: string;
  entry_id: string;
  version: string;
  title: string;
  category: KnowledgeCategory;
  category_name: string;
  summary: string;
  content: string;
  tags: string[];
  safety_notes: string[];
  provenance: KnowledgeProvenance;
  status: string;
  status_name: string;
  submitted_by: string;
  submitted_at: string;
  reviewed_by: string | null;
  reviewed_at: string | null;
  review_rationale: string;
  git_commit_hash: string;
  git_path: string;
  published_at: string | null;
  metadata: Record<string, unknown>;
  created_at: string;
  updated_at: string;
}

export interface KnowledgeCreateInput {
  entry_id: string;
  version: string;
  title: string;
  category: KnowledgeCategory;
  summary: string;
  content: string;
  tags?: string[];
  safety_notes?: string[];
  source?: string;
  finding_ids?: string[];
  submit?: boolean;
}

export interface KnowledgeReviewInput {
  decision: "APPROVE" | "REJECT" | "REQUEST_CHANGES";
  rationale?: string;
}
