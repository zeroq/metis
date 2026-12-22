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
    await updateEngagement.mutateAsync({
      name: values.name,
      description: values.description,
      status: values.status,
      allowed_tools: values.allowedTools,
      execution_policy: {
        ...engagementQuery.data.execution_policy,
        require_isolation: values.requireIsolation,
      },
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
