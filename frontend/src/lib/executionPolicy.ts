import type { ExecutionPolicy } from "../types/api";

export const DEFAULT_EXECUTION_POLICY: Required<ExecutionPolicy> = {
  allowed_kinds: ["cli", "mcp_stdio", "mcp_http"],
  max_timeout_seconds: 300,
  max_output_bytes: 2_097_152,
  max_arguments: 20,
  max_targets: 50,
  max_memory_mb: 1024,
  max_cpus: 2,
  require_isolation: false,
};
