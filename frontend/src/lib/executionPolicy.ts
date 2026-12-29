import type { AutonomyPolicy, ExecutionPolicy } from "../types/api";

export const DEFAULT_EXECUTION_POLICY: Required<ExecutionPolicy> = {
  allowed_kinds: ["cli", "mcp_stdio", "mcp_http"],
  max_timeout_seconds: 300,
  max_output_bytes: 2_097_152,
  max_arguments: 20,
  max_targets: 50,
  max_memory_mb: 1024,
  max_cpus: 2,
  require_isolation: false,
  max_requests_per_second_per_target: 0,
  max_requests_per_minute_per_target: 0,
  min_target_interval_ms: 0,
  max_concurrent_tool_calls_per_target: 0,
  max_concurrent_agent_runs_per_target: 0,
  blackout_windows: [],
};


export const DEFAULT_AUTONOMY_POLICY: Required<AutonomyPolicy> = {
  mode: "AUTONOMOUS",
  require_activation_approval: true,
  require_scope_expansion_approval: true,
  require_intrusive_action_approval: true,
  approval_required_tools: [],
  require_report_release_approval: false,
  attention_required_for_questions: true,
  approval_ttl_seconds: 86400,
  attention_ttl_seconds: 3600,
};
