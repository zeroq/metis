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

export interface BlackoutWindow {
  start: string;
  end: string;
  timezone: string;
  days?: string[];
}

export interface ExecutionPolicy {
  allowed_kinds?: ExecutionKind[];
  max_timeout_seconds?: number;
  max_output_bytes?: number;
  max_arguments?: number;
  max_targets?: number;
  max_memory_mb?: number;
  max_cpus?: number;
  require_isolation?: boolean;
  max_requests_per_second_per_target?: number;
  max_requests_per_minute_per_target?: number;
  min_target_interval_ms?: number;
  max_concurrent_tool_calls_per_target?: number;
  max_concurrent_agent_runs_per_target?: number;
  blackout_windows?: BlackoutWindow[];
}

export interface ExecutionStatus {
  engagement_id: string;
  slug: string;
  status: EngagementStatus;
  stopped: boolean;
  stopped_at: string | null;
  stopped_by: string | null;
  stop_reason: string;
  limits: {
    allowed_kinds: ExecutionKind[];
    max_timeout_seconds: number | null;
    max_output_bytes: number | null;
    max_arguments: number | null;
    max_targets: number | null;
    max_memory_mb: number | null;
    max_cpus: number | null;
    require_isolation: boolean;
    max_requests_per_second_per_target: number;
    max_requests_per_minute_per_target: number;
    min_target_interval_ms: number;
    max_concurrent_tool_calls_per_target: number;
    max_concurrent_agent_runs_per_target: number;
    blackout_windows: BlackoutWindow[];
  };
  throttling: {
    enabled: boolean;
    active: boolean;
    active_blackout_window: BlackoutWindow | null;
    recent_blocked_count: number;
    last_blocked_at: string | null;
    last_blocked_reason: string;
  };
  active: {
    agent_runs: number;
    paused_tasks: number;
    running_tool_invocations: number;
  };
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

export interface EvidencePolicy {
  scan_on_capture?: boolean;
  require_redaction_by_default?: boolean;
  purge_requires_approval?: boolean;
  retention_days_by_classification?: Partial<Record<Classification, number>>;
  pii_patterns?: Array<"EMAIL" | "PHONE" | "SSN" | "CREDIT_CARD" | "IPV4">;
  custom_patterns?: Array<{
    name: string;
    pattern: string;
    case_insensitive?: boolean;
  }>;
}

export interface Engagement {
  id: string;
  slug: string;
  name: string;
  description: string;
  status: EngagementStatus;
  allowed_tools: string[];
  execution_policy: ExecutionPolicy;
  execution_stopped_at?: string | null;
  execution_stop_reason?: string;
  execution_stopped_by?: string | null;
  autonomy_policy: AutonomyPolicy;
  model_policy: ModelPolicy;
  evidence_policy?: EvidencePolicy;
  completion_policy?: CompletionPolicy;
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
  model_policy?: ModelPolicy;
  evidence_policy?: EvidencePolicy;
  completion_policy?: CompletionPolicy;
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
    | "model_policy"
    | "evidence_policy"
    | "completion_policy"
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

export type ReconCandidateState =
  | "READY"
  | "PENDING_APPROVAL"
  | "EXPANDED"
  | "REJECTED";

export interface ReconCandidateSource {
  rule_id?: string;
  rule_type?: RuleType;
  target_kind?: TargetKind;
  pattern?: string;
}

export interface ReconExpansionCandidate {
  id: string;
  kind: "DOMAIN" | "IP" | "URL_PREFIX" | "CIDR" | "WILDCARD";
  value: string;
  state: ReconCandidateState;
  reason: string;
  resolved_addresses: string[];
  sources: ReconCandidateSource[];
  approval_id: string | null;
  approval_status: string | null;
  created_at: string;
  updated_at: string;
}

export interface ReconExpansionRuleSummary {
  scope_rule_id: string;
  pattern: string;
  target_kind: TargetKind;
  candidate_count: number;
  state_counts: Record<string, number>;
}

export interface ReconExpansionSummary {
  schema_version: number;
  generated_at: string;
  counts: Record<string, number>;
  total: number;
  rules: ReconExpansionRuleSummary[];
  candidates: ReconExpansionCandidate[];
}

export interface CompletionPolicy {
  required_categories?: Array<"recon" | "web" | "api" | "validation" | "poc">;
  require_all_scope_units?: boolean;
  require_all_targets_processed?: boolean;
  require_endpoint_tests?: boolean;
  require_candidate_findings_resolved?: boolean;
  require_pocs_settled?: boolean;
  require_evidence_review_resolved?: boolean;
  require_no_blocking_attention?: boolean;
  auto_complete?: boolean;
  stall_no_progress_seconds?: number;
  max_failed_attempts?: number;
  [key: string]: unknown;
}

export interface CoverageCategory {
  applicable: boolean;
  status: string;
  complete: boolean;
  required: boolean;
  reasons: string[];
  counts: Record<string, number>;
}

export interface CoverageBlocker {
  criterion: string;
  kind: string;
  message: string;
  id?: string;
}

export interface CoverageScopeUnit {
  id: string;
  rule_type: string;
  target_kind: TargetKind;
  pattern: string;
  status: string;
  candidate_ids: string[];
  reasons: string[];
}

export interface CoverageEndpoint {
  id: string;
  target_id: string;
  method: string;
  url: string;
  endpoint_class: string;
  auth_context: string;
  status: string;
  task_ids: string[];
  reasons: string[];
}

export interface CoverageTarget {
  id: string;
  kind: string;
  identifier: string;
  status: string;
  endpoint_ids: string[];
  endpoint_count: number;
  reasons: string[];
}

export interface CoveragePendingGate {
  id: string;
  action_type: string;
  status: string;
  rationale: string;
  task_id: string | null;
}

export interface AssessmentCoverageSummary {
  schema_version: number;
  engagement: string;
  evaluated_at: string;
  completion_policy: CompletionPolicy;
  scope: {
    approved_units: number;
    status: string;
    units: CoverageScopeUnit[];
  };
  targets: {
    total: number;
    processed: number;
    items: CoverageTarget[];
  };
  endpoints: {
    total: number;
    covered: number;
    skipped: number;
    unresolved: CoverageEndpoint[];
    items: CoverageEndpoint[];
  };
  endpoint_classes: Record<
    string,
    { total: number; status: string; endpoint_ids: string[] }
  >;
  auth_contexts: Record<
    string,
    { total: number; status: string; endpoint_ids: string[] }
  >;
  categories: Record<string, CoverageCategory>;
  findings: {
    total: number;
    confirmed: string[];
    unresolved: string[];
    by_status: Record<string, number>;
    open_challenges: Array<{
      id: string;
      finding_id: string;
      kind: string;
      message: string;
    }>;
  };
  pocs: {
    settled: number;
    items: Array<{
      finding_id: string;
      title: string;
      status: string;
      reason: string;
    }>;
  };
  evidence_review?: {
    pending_count: number;
    pending_artifacts: Array<{
      id: string;
      artifact_type: string;
      scan_status: string;
      requires_review: boolean;
      open_finding_count: number;
      finding_id: string | null;
    }>;
  };
  unresolved_evidence_questions: Array<{
    kind: string;
    id: string;
    summary: string;
  }>;
  pending_attention: {
    human_attention: string[];
    gates: CoveragePendingGate[];
  };
  completion: {
    is_complete: boolean;
    can_complete: boolean;
    eligible: boolean;
    auto_complete: boolean;
    blocking_reasons: string[];
    blocking_items: CoverageBlocker[];
    criteria: Record<string, unknown>;
  };
  stats: Record<string, number>;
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
  | "HTTP_REQUEST"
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

export type EvidenceScanStatus = "NOT_SCANNED" | "CLEAN" | "FLAGGED";

export interface EvidenceScanFinding {
  id: string;
  artifact: string;
  category: "SECRET" | "PII" | "CUSTOM";
  rule_name: string;
  severity: "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
  status: "OPEN" | "ACKNOWLEDGED" | "REDACTED" | "FALSE_POSITIVE" | "ACCEPTED" | "RESOLVED";
  preview: string;
  match_sha256: string;
  suggested_replacement: string;
  line_number: number | null;
  review_note: string;
  reviewed_by: string | null;
  reviewed_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface EvidenceLegalHold {
  id: string;
  engagement: string;
  artifact: string | null;
  reason: string;
  reference: string;
  active: boolean;
  placed_by: string | null;
  placed_by_name: string;
  placed_at: string;
  released_by: string | null;
  released_by_name: string;
  released_at: string | null;
  release_reason: string;
}

export interface EvidencePurgeRequest {
  id: string;
  engagement: string;
  artifact: string;
  status:
    | "PENDING_APPROVAL"
    | "APPROVED"
    | "DENIED"
    | "RUNNING"
    | "COMPLETED"
    | "FAILED"
    | "CANCELLED";
  reason: string;
  requested_by: string | null;
  requested_by_name: string;
  approval_id: string | null;
  artifact_sha256: string;
  failure_reason: string;
  created_at: string;
  updated_at: string;
  completed_at: string | null;
}

export interface EvidenceRetentionSummary {
  engagement_id: string;
  policy: {
    retention_days_by_classification: Partial<Record<Classification, number>>;
    purge_requires_approval: boolean;
  };
  checked_at: string;
  expired_count: number;
  legal_hold_blocked_count: number;
  expired_artifact_ids: string[];
  legal_hold_blocked_artifact_ids: string[];
  dry_run?: boolean;
  results?: Array<{
    artifact_id: string;
    action: string;
    reason?: string;
    purge_request_id?: string;
    approval_id?: string;
  }>;
}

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
  scan_status?: EvidenceScanStatus;
  requires_review?: boolean;
  purged_at?: string | null;
  purged_by_name?: string;
  purge_reason?: string;
  scan_findings?: EvidenceScanFinding[];
  open_finding_count?: number;
  legal_hold?: boolean;
  retention_expires_at?: string | null;
  export_safe?: boolean;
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

export type TrafficSource = "PROXY" | "TOOL" | "REPLAY" | "IMPORT";
export type TrafficBindingRole = "PRIMARY" | "SUPPORTING" | "VALIDATION";

export interface TrafficFindingBinding {
  id: string;
  exchange: string;
  finding: string;
  finding_title: string;
  role: TrafficBindingRole;
  note: string;
  bound_by: string | null;
  bound_by_name: string;
  created_at: string;
  updated_at: string;
}

export interface TrafficExchange {
  id: string;
  engagement: string;
  source: TrafficSource;
  method: string;
  url: string;
  scheme: string;
  host: string;
  port: number | null;
  path: string;
  query: string;
  status_code: number | null;
  reason_phrase: string;
  request_headers: Record<string, string>;
  response_headers: Record<string, string>;
  request_media_type: string;
  response_media_type: string;
  request_size: number;
  response_size: number;
  duration_ms: number | null;
  request_evidence: string | null;
  response_evidence: string | null;
  request_evidence_purged: boolean;
  response_evidence_purged: boolean;
  tool_invocation: string | null;
  tool_id: string;
  tool_version: string;
  agent_run_id: string | null;
  task_id: string | null;
  target: string | null;
  endpoint: string | null;
  correlation_id: string;
  metadata: Record<string, unknown>;
  capture_error: string;
  response_incomplete: boolean;
  response_incomplete_reason: string;
  response_bytes_received: number | null;
  response_expected_length: number | null;
  response_read_error: string;
  bindings: TrafficFindingBinding[];
  captured_at: string;
}

export interface TrafficFilters {
  page?: number;
  search?: string;
  method?: string;
  status_code?: string;
  host?: string;
  source?: string;
  task_id?: string;
  target_id?: string;
  endpoint_id?: string;
  finding_id?: string;
}

export interface TrafficBindInput {
  finding_id: string;
  role?: TrafficBindingRole;
  note?: string;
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
  | "PAUSED"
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
  failure_reason?: string | null;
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

export type ReportStatus =
  | "GENERATED"
  | "IN_REVIEW"
  | "CHANGES_REQUESTED"
  | "APPROVED"
  | "REJECTED"
  | "RELEASED"
  | "SUPERSEDED";

export type ReportEvidenceExclusionAction =
  | "create_redacted_derivative"
  | "restricted_classification"
  | "review_evidence"
  | "none";

export interface ReportEvidenceExclusion {
  id: string;
  reason: string;
  artifact_type?: ArtifactType;
  classification?: Classification;
  redaction_status?: RedactionStatus;
  scan_status?: EvidenceScanStatus;
  requires_review?: boolean;
  action?: ReportEvidenceExclusionAction;
  action_label?: string;
  can_auto_prepare?: boolean;
  resolved?: boolean;
  resolved_by_derivative_id?: string;
}

export interface ReportEvidenceReadiness {
  engagement_id: string;
  linked_evidence_count: number;
  safe_evidence_count: number;
  derivative_prepared_count: number;
  excluded_evidence_count: number;
  unresolved_evidence_count: number;
  auto_preparable_count: number;
  ready: boolean;
  excluded_evidence: ReportEvidenceExclusion[];
  next_steps: string[];
}

export interface ReportEvidencePrepareResult {
  created_derivatives: Array<{
    source_artifact_id: string;
    derivative_id: string;
    derivative_sha256: string;
    changed: boolean;
    matched_rules: string[];
  }>;
  blocked: Array<{
    id: string;
    reason: string;
    action: ReportEvidenceExclusionAction;
    message: string;
  }>;
  readiness: ReportEvidenceReadiness;
}

export interface Report {
  id: string;
  engagement: string;
  title: string;
  template: ReportTemplate;
  template_name: string;
  template_version: string;
  template_commit_hash: string;
  template_path: string;
  template_sha256: string;
  status: ReportStatus;
  status_name: string;
  generated_by: string;
  reviewed_by: string;
  reviewed_at: string | null;
  review_rationale: string;
  released_by: string;
  released_at: string | null;
  release_rationale: string;
  regenerated_from: string | null;
  git_commit_hash: string;
  git_path: string;
  manifest_path: string;
  html_path: string;
  html_sha256: string;
  pdf_path: string;
  pdf_sha256: string;
  sha256: string;
  manifest_sha256: string;
  finding_count: number;
  evidence_count: number;
  excluded_evidence_count?: number;
  excluded_evidence?: ReportEvidenceExclusion[];
  source_hash: string;
  metadata: Record<string, unknown>;
  created_at: string;
  updated_at: string;
}

export interface ReportListItem {
  id: string;
  title: string;
  template: ReportTemplate;
  template_name: string;
  template_version?: string;
  status: ReportStatus;
  status_name: string;
  generated_by: string;
  reviewed_by?: string;
  reviewed_at?: string | null;
  review_rationale?: string;
  released_by?: string;
  released_at?: string | null;
  release_rationale?: string;
  regenerated_from?: string | null;
  finding_count: number;
  evidence_count: number;
  excluded_evidence_count?: number;
  excluded_evidence?: ReportEvidenceExclusion[];
  source_hash: string;
  sha256: string;
  manifest_sha256: string;
  html_sha256?: string;
  pdf_sha256?: string;
  git_commit_hash: string;
  git_path: string;
  manifest_path: string;
  html_path?: string;
  pdf_path?: string;
  created_at: string;
  updated_at?: string;
}

export interface ReportCreateInput {
  title?: string;
  template?: ReportTemplate;
}

export interface ReportRationaleInput {
  rationale?: string;
}

export interface ReportReviewInput {
  decision: "APPROVE" | "REQUEST_CHANGES" | "REJECT";
  rationale?: string;
}

export interface ReportDiffEntry {
  added: Array<Record<string, unknown>>;
  removed: Array<Record<string, unknown>>;
  changed: Array<Record<string, unknown>>;
}

export interface ReportDiff {
  report_id: string;
  report_source_hash: string;
  current_source_hash: string;
  has_changes: boolean;
  findings: ReportDiffEntry;
  evidence: ReportDiffEntry;
  counts: {
    findings_added: number;
    findings_removed: number;
    findings_changed: number;
    evidence_added: number;
    evidence_removed: number;
    evidence_changed: number;
  };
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
  content?: string;
  tags: string[];
  safety_notes: string[];
  provenance: KnowledgeProvenance;
  path: string;
  commit_hash: string;
  lifecycle_status?: string;
  proposal_id?: string | null;
  owner?: string;
  assigned_reviewer?: string;
  supersedes?: string | null;
  superseded_by?: string | null;
  retired_at?: string | null;
  retired_by?: string;
  retirement_rationale?: string;
  last_revalidated_at?: string | null;
  review_due_at?: string | null;
  revalidation_interval_days?: number;
  published_at?: string | null;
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
  owner?: string;
  assigned_reviewer?: string;
  assigned_at?: string | null;
  assigned_by?: string;
  supersedes?: string | null;
  superseded_by?: string | null;
  retired_at?: string | null;
  retired_by?: string;
  retirement_rationale?: string;
  last_revalidated_at?: string | null;
  review_due_at?: string | null;
  revalidation_interval_days?: number;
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
  revalidation_interval_days?: number;
  submit?: boolean;
}

export interface KnowledgeReviewInput {
  decision: "APPROVE" | "REJECT" | "REQUEST_CHANGES";
  rationale?: string;
}

export interface KnowledgeAssignInput {
  assigned_reviewer?: string;
  owner?: string;
  rationale?: string;
}

export interface KnowledgeRetireInput {
  rationale: string;
}

export interface KnowledgeRevalidateInput {
  rationale?: string;
  revalidation_interval_days?: number;
}

export interface KnowledgeReviewer {
  username: string;
  role: string;
}

export interface KnowledgeSnapshot {
  id?: string;
  entry_id?: string;
  version: string;
  title: string;
  category: string;
  summary: string;
  content: string;
  tags: string[];
  safety_notes: string[];
  provenance: Record<string, unknown>;
  status?: string;
  git_commit_hash?: string;
  git_path?: string;
  published_at?: string | null;
  path?: string;
  commit_hash?: string;
}

export interface KnowledgeFieldChange {
  before: unknown;
  after: unknown;
  changed: boolean;
}

export interface KnowledgeDiff {
  proposal_id: string;
  entry_id: string;
  proposed_version: string;
  published_version: string | null;
  is_new: boolean;
  has_changes: boolean;
  changes: Record<string, KnowledgeFieldChange>;
  content_diff: string[];
  published: KnowledgeSnapshot | null;
  proposed: KnowledgeSnapshot;
  prior_versions: KnowledgeSnapshot[];
}

export interface KnowledgeCatalogFilters {
  q?: string;
  category?: string;
  tag?: string;
  lifecycle?: string;
}

// ---------------------------------------------------------------------------
// Agent runs, observability, and budgets (#29)
// ---------------------------------------------------------------------------

export type AgentRunStatus =
  | "CLAIMED"
  | "RUNNING"
  | "WAITING_FOR_INPUT"
  | "WAITING_FOR_APPROVAL"
  | "COMPLETED"
  | "FAILED"
  | "TIMED_OUT"
  | "INTERRUPTED"
  | "CANCELLED";

export interface AgentRunKnowledgeReference {
  id: string;
  version: string;
  commit_hash: string;
  path: string;
  title: string;
  category: string;
}

export interface RunTimelineEntry {
  kind: "event" | "tool";
  id: string;
  event_type: string;
  timestamp: string;
  summary: string;
  data: Record<string, unknown>;
}

export interface AgentRun {
  id: string;
  engagement_id: string;
  task_id: string | null;
  task_title: string | null;
  agent_id: string;
  agent_version: string;
  agent_commit_hash: string;
  agent_role: string;
  provider: string;
  model: string;
  status: AgentRunStatus;
  attempt_number: number;
  worker_id: string;
  correlation_id: string;
  metadata: Record<string, unknown>;
  output: Record<string, unknown>;
  usage: Record<string, unknown>;
  prompt_tokens: number;
  completion_tokens: number;
  total_tokens: number;
  estimated_cost_usd: string;
  latency_ms: number | null;
  metrics: Record<string, unknown>;
  stream_text: string | null;
  error_message: string;
  lease_expires_at: string | null;
  started_at: string | null;
  finished_at: string | null;
  created_at: string;
  updated_at: string;
  timeline: RunTimelineEntry[] | null;
  knowledge_used: AgentRunKnowledgeReference[];
  can_cancel: boolean;
  can_requeue: boolean;
}

export interface BudgetAlert {
  id: string;
  engagement_id?: string;
  budget_id?: string;
  kind: string;
  message: string;
  token_usage: number;
  cost_usage_usd: string;
  token_budget: number | null;
  cost_budget_usd: string | null;
  created_at: string;
}

export interface BudgetUsage {
  prompt_tokens: number;
  completion_tokens: number;
  total_tokens: number;
  estimated_cost_usd: string;
}

export interface BudgetSnapshot {
  configured: boolean;
  budget_id: string | null;
  updated_at: string | null;
  token_budget: number | null;
  cost_budget_usd: string | null;
  alert_threshold_percent: number | null;
  hard_stop: boolean;
  token_percent: number | null;
  cost_percent: number | null;
  token_exceeded: boolean;
  cost_exceeded: boolean;
  token_threshold_reached: boolean;
  cost_threshold_reached: boolean;
  exceeded: boolean;
  threshold_reached: boolean;
  blocked: boolean;
  usage: BudgetUsage;
  alerts: BudgetAlert[];
}

export interface BudgetUpdateInput {
  token_budget?: number | null;
  cost_budget_usd?: string | number | null;
  alert_threshold_percent?: number;
  hard_stop?: boolean;
  rationale?: string;
}

export interface PerAgentObservability {
  agent_id: string;
  agent_role: string;
  run_count: number;
  completed: number;
  failed: number;
  total_tokens: number;
  estimated_cost_usd: string;
  provider_calls: number;
  rate_limits: number;
}

export interface ObservabilitySummary {
  engagement_id: string;
  run_counts: Record<string, number>;
  total_runs: number;
  latency_ms: {
    average: number | null;
    max: number | null;
    min: number | null;
    samples: number;
  };
  usage: {
    prompt_tokens: number;
    completion_tokens: number;
    total_tokens: number;
    estimated_cost_usd: string;
    cost_per_token_usd: string | null;
  };
  metrics: {
    provider_calls: number;
    provider_retries: number;
    rate_limits: number;
    tool_calls: number;
    tool_failures: number;
    errors: number;
    provider_latency_ms: number;
  };
  per_agent: PerAgentObservability[];
  budget: BudgetSnapshot;
  pricing_configured: boolean;
}

// ---------------------------------------------------------------------------
// Collaboration routing, planning, and conflicts (#30)
// ---------------------------------------------------------------------------

export type MessageRecipientType =
  | "BROADCAST"
  | "AGENT"
  | "ROLE"
  | "HUMAN"
  | "ENGAGEMENT";

export interface AgentMessageRoute {
  id: string;
  recipient_type: string;
  recipient: string;
  status: string;
  reason: string;
  task_id: string | null;
  dispatched_at: string | null;
}

export interface AgentMessage {
  id: string;
  engagement_id: string;
  task_id: string | null;
  finding_id: string | null;
  agent_run_id: string | null;
  sender_type: string;
  sender_actor: string | null;
  sender: string;
  recipient_type: MessageRecipientType;
  recipient: string;
  recipient_role: string;
  thread_id: string;
  mentions: string[];
  parent_message_id: string | null;
  message_type: string;
  schema_version: number;
  payload: Record<string, unknown>;
  routes: AgentMessageRoute[];
  is_read: boolean;
  read_at: string | null;
  task: AgentMessageTaskLink | null;
  finding: AgentMessageFindingLink | null;
  reply_count: number;
  can_reply: boolean;
  correlation_id: string | null;
  created_at: string;
}

export interface AgentMessageCreateInput {
  message_type: string;
  payload?: Record<string, unknown>;
  schema_version?: number;
  task_id?: string | null;
  finding_id?: string | null;
  recipient_type?: MessageRecipientType;
  recipient?: string;
  recipient_role?: string;
  thread_id?: string;
  mentions?: string[];
  parent_message_id?: string | null;
  correlation_id?: string;
}

export interface MessageRoute {
  id: string;
  engagement_id: string;
  message_id: string;
  recipient_type: string;
  recipient: string;
  status: string;
  reason: string;
  task_id: string | null;
  created_at: string;
  dispatched_at: string | null;
}

export interface OrchestrationDecision {
  id: string;
  engagement_id: string;
  action: string;
  idempotency_key: string;
  source_event_id: string | null;
  task_id: string | null;
  rationale: string;
  details: Record<string, unknown>;
  created_at: string;
}

export interface PlanStep {
  id: string;
  key: string;
  title: string;
  description: string;
  assigned_agent: string;
  depends_on_keys: string[];
  requires_approval: boolean;
  approval_reason: string;
  task_id: string | null;
  task_status: string | null;
  status: string;
  metadata: Record<string, unknown>;
  position: number;
  created_at: string;
  updated_at: string;
}

export interface EngagementPlan {
  id: string;
  engagement_id: string;
  objective: string;
  status: string;
  idempotency_key: string | null;
  created_by: string | null;
  metadata: Record<string, unknown>;
  steps: PlanStep[];
  created_at: string;
  updated_at: string;
}

export interface PlanStepCreateInput {
  key: string;
  title: string;
  description?: string;
  assigned_agent: string;
  depends_on?: string[];
  priority?: string;
  scope?: string;
  requires_approval?: boolean;
  approval_reason?: string;
  metadata?: Record<string, unknown>;
}

export interface EngagementPlanCreateInput {
  objective: string;
  steps: PlanStepCreateInput[];
  idempotency_key?: string | null;
  metadata?: Record<string, unknown>;
}

export interface Conflict {
  id: string;
  engagement_id: string;
  kind: string;
  status: string;
  dedupe_key: string;
  summary: string;
  details: Record<string, unknown>;
  finding_id: string | null;
  source_message_id: string | null;
  escalation_approval_id: string | null;
  resolution: string;
  resolved_by: string | null;
  resolved_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface ConflictResolveInput {
  resolution: string;
  status?: "RESOLVED" | "DISMISSED";
  rationale?: string;
}

// ---------------------------------------------------------------------------
// Phase 6: inbox, provider routing, and secret credentials (#27/#28/#31)
// ---------------------------------------------------------------------------

export interface AgentMessageTaskLink {
  id: string;
  title: string;
  status: string;
}

export interface AgentMessageFindingLink {
  id: string;
  title: string;
  status: string;
  severity: string;
}

export interface AgentMessageInboxResponse extends PaginatedResponse<AgentMessage> {
  unread_count: number;
}

export interface AgentMessageReplyInput {
  payload: Record<string, unknown>;
  message_type?: string;
  idempotency_key?: string;
  rationale?: string;
}

export interface AgentMessageThread {
  root_message_id: string;
  thread_id: string;
  messages: AgentMessage[];
}

export interface AgentMessageReadState {
  message_id: string;
  is_read: boolean;
  read_at: string | null;
}

export interface ModelRouteRule {
  provider: string;
  model?: string;
  priority?: number;
  required_capabilities?: string[];
  secret_ref?: string;
}

export interface ModelPolicy {
  default_provider?: string;
  default_model?: string;
  allowed_providers?: string[];
  role_routes?: Record<string, ModelRouteRule>;
  capability_routes?: Record<string, ModelRouteRule>;
  fallback_routes?: ModelRouteRule[];
}

export interface EngagementModelPolicyResponse {
  engagement_id: string;
  model_policy: ModelPolicy;
}

export interface ProviderRoute {
  id: string;
  name: string;
  agent_role: string;
  capability_tier: string;
  provider: string;
  model: string;
  priority: number;
  enabled: boolean;
  required_capabilities: string[];
  metadata: Record<string, unknown>;
  created_at: string;
  updated_at: string;
}

export interface ProviderRouteInput {
  name: string;
  agent_role?: string;
  capability_tier?: string;
  provider: string;
  model?: string;
  priority?: number;
  enabled?: boolean;
  required_capabilities?: string[];
  metadata?: Record<string, unknown>;
}

export interface ProviderDefaultConfigured {
  default_provider: string;
  default_model: string;
  configured: boolean;
  valid: boolean;
  validation_error: string;
  updated_by: string | null;
  updated_at: string | null;
}

export interface ProviderDefaultEnvironment {
  default_provider: string;
  default_model: string;
}

export interface ProviderDefaultEffective {
  default_provider: string;
  default_model: string;
  source: string;
  source_label: string;
}

export interface ProviderCredentialStatus {
  provider: string;
  key_name: string;
  configured: boolean;
  status: "CONFIGURED" | "MISSING" | string;
}

export interface ProviderDefaultChange {
  id: string;
  actor: string | null;
  actor_name: string;
  action: string;
  previous_provider: string;
  previous_model: string;
  new_provider: string;
  new_model: string;
  rationale: string;
  created_at: string;
}

export interface EffectiveRouteResolution {
  provider: string;
  model: string;
  source: string;
  source_label: string;
  rule_name: string;
  excluded_count: number;
}

export interface ProviderDefaultsSnapshot {
  configured: ProviderDefaultConfigured;
  environment: ProviderDefaultEnvironment;
  effective: ProviderDefaultEffective;
  credentials: ProviderCredentialStatus[];
  recent_changes: ProviderDefaultChange[];
  precedence: string[];
  can_manage: boolean;
  resolution?: EffectiveRouteResolution;
  changed?: boolean;
}

export interface ProviderDefaultsUpdateInput {
  default_provider?: string;
  default_model?: string;
  rationale?: string;
}

export interface ProviderHealth {
  id: string;
  provider: string;
  model: string;
  status: "HEALTHY" | "DEGRADED" | "UNAVAILABLE" | string;
  consecutive_failures: number;
  failure_count: number;
  success_count: number;
  last_error_code: string;
  last_error_summary: string;
  last_success_at: string | null;
  last_failure_at: string | null;
  last_checked_at: string | null;
  cooldown_until: string | null;
  metadata: Record<string, unknown>;
  updated_at: string;
}

export type SecretBackend =
  | "ENV"
  | "VAULT"
  | "AWS_SECRETS_MANAGER"
  | "GCP_SECRET_MANAGER"
  | "AZURE_KEY_VAULT";

export interface SecretCredential {
  id: string;
  engagement_id: string | null;
  provider: string;
  name: string;
  backend: SecretBackend;
  secret_ref: string;
  options: Record<string, unknown>;
  status: string;
  version: number;
  last_validated_at: string | null;
  last_rotated_at: string | null;
  next_rotation_at: string | null;
  rotation_interval_seconds: number;
  last_error: string;
  created_by: string | null;
  created_at: string;
  updated_at: string;
}

export interface SecretCredentialInput {
  provider: string;
  name: string;
  backend: SecretBackend;
  secret_ref?: string;
  options?: Record<string, unknown>;
  rotation_interval_seconds?: number;
}

export interface SecretCredentialRotateInput {
  new_secret_ref?: string;
  options?: Record<string, unknown>;
  rationale?: string;
}

export interface SecretCredentialUpdateInput {
  secret_ref?: string;
  options?: Record<string, unknown>;
  rotation_interval_seconds?: number;
  rationale?: string;
}

export interface SecretAccessAudit {
  id: string;
  engagement_id: string | null;
  credential_id: string | null;
  provider: string;
  secret_name: string;
  backend: string;
  action: string;
  success: boolean;
  error_code: string;
  detail: string;
  actor: string | null;
  actor_name: string;
  correlation_id: string;
  created_at: string;
}
