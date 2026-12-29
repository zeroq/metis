import { Link, useNavigate, useParams } from "react-router-dom";

import {
  EngagementForm,
  type EngagementFormValues,
} from "../components/EngagementForm";
import { ErrorState, LoadingState } from "../components/ui/StatePanels";
import { PageHeader } from "../components/ui/StatusBadge";
import {
  useEngagement,
  useUpdateEngagement,
} from "../hooks/useMetisQueries";
import { getErrorMessage } from "../lib/errors";

export function EngagementEditPage() {
  const { slug = "" } = useParams<{ slug: string }>();
  const navigate = useNavigate();
  const engagementQuery = useEngagement(slug);
  const updateEngagement = useUpdateEngagement(slug);

  if (!slug) {
    return (
      <ErrorState
        title="Engagement not specified"
        message="Return to the engagement list and choose an engagement."
      />
    );
  }

  async function handleSubmit(values: EngagementFormValues) {
    if (!engagementQuery.data) {
      return;
    }
    const existingPolicy = engagementQuery.data.execution_policy;
    const executionPolicy = {
      ...existingPolicy,
      require_isolation: values.requireIsolation,
    };
    const safetyFields: Array<{
      key:
        | "max_requests_per_second_per_target"
        | "max_requests_per_minute_per_target"
        | "min_target_interval_ms"
        | "max_concurrent_tool_calls_per_target"
        | "max_concurrent_agent_runs_per_target";
      value: number;
    }> = [
      {
        key: "max_requests_per_second_per_target",
        value: values.maxRequestsPerSecond,
      },
      {
        key: "max_requests_per_minute_per_target",
        value: values.maxRequestsPerMinute,
      },
      { key: "min_target_interval_ms", value: values.minTargetIntervalMs },
      {
        key: "max_concurrent_tool_calls_per_target",
        value: values.maxConcurrentToolCalls,
      },
      {
        key: "max_concurrent_agent_runs_per_target",
        value: values.maxConcurrentAgentRuns,
      },
    ];
    for (const field of safetyFields) {
      if (existingPolicy[field.key] !== undefined || field.value !== 0) {
        executionPolicy[field.key] = field.value;
      }
    }
    if (
      existingPolicy.blackout_windows !== undefined ||
      values.blackoutWindows.length > 0
    ) {
      executionPolicy.blackout_windows = values.blackoutWindows;
    }
    await updateEngagement.mutateAsync({
      name: values.name,
      description: values.description,
      status: values.status,
      allowed_tools: values.allowedTools,
      execution_policy: executionPolicy,
      autonomy_policy: {
        ...engagementQuery.data.autonomy_policy,
        require_scope_expansion_approval:
          values.requireScopeExpansionApproval,
        require_intrusive_action_approval:
          values.requireIntrusiveActionApproval,
        require_report_release_approval: values.requireReportReleaseApproval,
      },
    });
    navigate(`/engagements/${encodeURIComponent(slug)}`);
  }

  return (
    <>
      <p className="mb-3 text-sm">
        <Link
          to={`/engagements/${encodeURIComponent(slug)}`}
          className="text-sky-700 hover:text-sky-900 hover:underline"
        >
          ← Back to engagement
        </Link>
      </p>
      <PageHeader
        title="Edit engagement"
        description="Changes are committed to the versioned engagement document and recorded in the audit trail."
      />

      {engagementQuery.isLoading && (
        <LoadingState label="Loading engagement…" />
      )}
      {engagementQuery.isError && (
        <ErrorState
          title="Could not load engagement"
          message={getErrorMessage(engagementQuery.error)}
          onRetry={() => void engagementQuery.refetch()}
        />
      )}
      {engagementQuery.data && (
        <EngagementForm
          mode="edit"
          initialValues={{
            slug: engagementQuery.data.slug,
            name: engagementQuery.data.name,
            description: engagementQuery.data.description,
            status: engagementQuery.data.status,
            allowedTools: engagementQuery.data.allowed_tools,
            requireIsolation: Boolean(
              engagementQuery.data.execution_policy.require_isolation,
            ),
            maxRequestsPerSecond:
              engagementQuery.data.execution_policy
                .max_requests_per_second_per_target ?? 0,
            maxRequestsPerMinute:
              engagementQuery.data.execution_policy
                .max_requests_per_minute_per_target ?? 0,
            minTargetIntervalMs:
              engagementQuery.data.execution_policy.min_target_interval_ms ?? 0,
            maxConcurrentToolCalls:
              engagementQuery.data.execution_policy
                .max_concurrent_tool_calls_per_target ?? 0,
            maxConcurrentAgentRuns:
              engagementQuery.data.execution_policy
                .max_concurrent_agent_runs_per_target ?? 0,
            blackoutWindows:
              engagementQuery.data.execution_policy.blackout_windows ?? [],
            requireScopeExpansionApproval:
              engagementQuery.data.autonomy_policy
                ?.require_scope_expansion_approval ?? true,
            requireIntrusiveActionApproval:
              engagementQuery.data.autonomy_policy
                ?.require_intrusive_action_approval ?? true,
            requireReportReleaseApproval:
              engagementQuery.data.autonomy_policy
                ?.require_report_release_approval ?? false,
          }}
          isSubmitting={updateEngagement.isPending}
          onSubmit={handleSubmit}
          cancelTo={`/engagements/${encodeURIComponent(slug)}`}
        />
      )}
    </>
  );
}
