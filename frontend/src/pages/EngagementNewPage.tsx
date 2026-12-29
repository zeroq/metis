import { Link, useNavigate } from "react-router-dom";

import {
  EngagementForm,
  type EngagementFormValues,
} from "../components/EngagementForm";
import { PageHeader } from "../components/ui/StatusBadge";
import { useCreateEngagement } from "../hooks/useMetisQueries";
import {
  DEFAULT_AUTONOMY_POLICY,
  DEFAULT_EXECUTION_POLICY,
} from "../lib/executionPolicy";

export function EngagementNewPage() {
  const navigate = useNavigate();
  const createEngagement = useCreateEngagement();

  async function handleSubmit(values: EngagementFormValues) {
    const created = await createEngagement.mutateAsync({
      slug: values.slug,
      name: values.name,
      description: values.description,
      status: values.status,
      allowed_tools: values.allowedTools,
      execution_policy: {
        ...DEFAULT_EXECUTION_POLICY,
        require_isolation: values.requireIsolation,
        max_requests_per_second_per_target: values.maxRequestsPerSecond,
        max_requests_per_minute_per_target: values.maxRequestsPerMinute,
        min_target_interval_ms: values.minTargetIntervalMs,
        max_concurrent_tool_calls_per_target: values.maxConcurrentToolCalls,
        max_concurrent_agent_runs_per_target: values.maxConcurrentAgentRuns,
        blackout_windows: values.blackoutWindows,
      },
      autonomy_policy: {
        ...DEFAULT_AUTONOMY_POLICY,
        require_scope_expansion_approval:
          values.requireScopeExpansionApproval,
        require_intrusive_action_approval:
          values.requireIntrusiveActionApproval,
        require_report_release_approval: values.requireReportReleaseApproval,
      },
    });
    navigate(`/engagements/${encodeURIComponent(created.slug)}`);
  }

  return (
    <>
      <p className="mb-3 text-sm">
        <Link
          to="/engagements"
          className="text-sky-700 hover:text-sky-900 hover:underline"
        >
          ← Back to engagements
        </Link>
      </p>
      <PageHeader
        title="New engagement"
        description="Define the reviewable engagement record. Scope defaults to deny until explicit scope rules are added; execution policy limits and isolation requirements can be adjusted after creation."
      />
      <EngagementForm
        mode="create"
        isSubmitting={createEngagement.isPending}
        onSubmit={handleSubmit}
        cancelTo="/engagements"
      />
    </>
  );
}
