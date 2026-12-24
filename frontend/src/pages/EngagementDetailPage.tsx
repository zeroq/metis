import { useState } from "react";
import { Link, useParams } from "react-router-dom";

import { ActivityStreamPanel } from "../components/ActivityStreamPanel";
import { CollaborationWhiteboard } from "../components/CollaborationWhiteboard";
import { ConfirmDialog } from "../components/ConfirmDialog";
import { ReconExpansionPanel } from "../components/ReconExpansionPanel";
import { ScopeRulesPanel } from "../components/ScopeRulesPanel";
import { TaskBoardPanel } from "../components/TaskBoardPanel";
import { Button } from "../components/ui/Button";
import { buttonClassName } from "../components/ui/buttonStyles";
import { Card } from "../components/ui/Card";
import {
  ErrorState,
  InlineAlert,
  LoadingState,
} from "../components/ui/StatePanels";
import { PageHeader, StatusBadge } from "../components/ui/StatusBadge";
import {
  useArchiveEngagement,
  useEngagement,
} from "../hooks/useMetisQueries";
import { getErrorMessage } from "../lib/errors";
import { formatDateTime } from "../lib/format";

export function EngagementDetailPage() {
  const { slug = "" } = useParams<{ slug: string }>();
  const engagementQuery = useEngagement(slug);
  const archiveEngagement = useArchiveEngagement();

  const [showArchiveConfirm, setShowArchiveConfirm] = useState(false);
  const [archiveError, setArchiveError] = useState<string | null>(null);

  if (!slug) {
    return (
      <ErrorState
        title="Engagement not specified"
        message="Return to the engagement list and choose an engagement."
      />
    );
  }

  async function handleConfirmArchive() {
    setArchiveError(null);
    try {
      await archiveEngagement.mutateAsync(slug);
      setShowArchiveConfirm(false);
    } catch (error) {
      setShowArchiveConfirm(false);
      setArchiveError(getErrorMessage(error));
    }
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

      {archiveError && (
        <div className="mb-4">
          <InlineAlert message={archiveError} />
        </div>
      )}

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
        <>
          <PageHeader
            title={engagementQuery.data.name}
            description={
              <>
                <span className="font-mono text-xs">
                  {engagementQuery.data.slug}
                </span>
                {engagementQuery.data.description
                  ? ` — ${engagementQuery.data.description}`
                  : ""}
              </>
            }
            actions={
              <>
                <StatusBadge value={engagementQuery.data.status} />
                <Link
                  to={`/engagements/${encodeURIComponent(
                    engagementQuery.data.slug,
                  )}/edit`}
                  className={buttonClassName("secondary")}
                >
                  Edit engagement
                </Link>
                {engagementQuery.data.status !== "ARCHIVED" && (
                  <Button
                    variant="danger"
                    onClick={() => {
                      setArchiveError(null);
                      setShowArchiveConfirm(true);
                    }}
                  >
                    Archive
                  </Button>
                )}
              </>
            }
          />

          <nav
            aria-label="Engagement workspaces"
            className="mb-6 flex flex-wrap gap-2"
          >
            <Link
              to={`/engagements/${encodeURIComponent(
                engagementQuery.data.slug,
              )}/targets`}
              className={buttonClassName("secondary")}
            >
              Targets &amp; endpoints
            </Link>
            <Link
              to={`/engagements/${encodeURIComponent(
                engagementQuery.data.slug,
              )}/evidence`}
              className={buttonClassName("secondary")}
            >
              Evidence browser
            </Link>
            <Link
              to={`/engagements/${encodeURIComponent(
                engagementQuery.data.slug,
              )}/findings`}
              className={buttonClassName("secondary")}
            >
              Findings
            </Link>
            <Link
              to={`/engagements/${encodeURIComponent(
                engagementQuery.data.slug,
              )}/approvals`}
              className={buttonClassName("secondary")}
            >
              Approvals
            </Link>
            <Link
              to={`/engagements/${encodeURIComponent(
                engagementQuery.data.slug,
              )}/agent-runs`}
              className={buttonClassName("secondary")}
            >
              Agent runs
            </Link>
            <Link
              to={`/engagements/${encodeURIComponent(
                engagementQuery.data.slug,
              )}/collaboration`}
              className={buttonClassName("secondary")}
            >
              Collaboration routing
            </Link>
            <Link
              to={`/engagements/${encodeURIComponent(
                engagementQuery.data.slug,
              )}/inbox`}
              className={buttonClassName("secondary")}
            >
              Human inbox
            </Link>
            <Link
              to={`/engagements/${encodeURIComponent(
                engagementQuery.data.slug,
              )}/agent-config`}
              className={buttonClassName("secondary")}
            >
              Provider &amp; secrets
            </Link>
            <Link
              to={`/engagements/${encodeURIComponent(
                engagementQuery.data.slug,
              )}/reports`}
              className={buttonClassName("secondary")}
            >
              Reports
            </Link>
            <Link
              to={`/engagements/${encodeURIComponent(
                engagementQuery.data.slug,
              )}/knowledge`}
              className={buttonClassName("secondary")}
            >
              Knowledge
            </Link>
            <Link
              to={`/engagements/${encodeURIComponent(
                engagementQuery.data.slug,
              )}/audit`}
              className={buttonClassName("secondary")}
            >
              Audit
            </Link>
          </nav>

          <div className="grid gap-6 lg:grid-cols-2">
            <Card title="Engagement metadata">
              <dl className="grid gap-4 text-sm sm:grid-cols-2">
                <div>
                  <dt className="text-xs uppercase tracking-wide text-slate-500">
                    Created by
                  </dt>
                  <dd className="mt-1 text-slate-800">
                    {engagementQuery.data.created_by}
                  </dd>
                </div>
                <div>
                  <dt className="text-xs uppercase tracking-wide text-slate-500">
                    Git document commit
                  </dt>
                  <dd className="mt-1 break-all font-mono text-xs text-slate-800">
                    {engagementQuery.data.git_commit_hash || "—"}
                  </dd>
                </div>
                <div>
                  <dt className="text-xs uppercase tracking-wide text-slate-500">
                    Allowed tools
                  </dt>
                  <dd className="mt-1 break-all text-slate-800">
                    {engagementQuery.data.allowed_tools.length > 0
                      ? engagementQuery.data.allowed_tools.join(", ")
                      : "None"}
                  </dd>
                </div>
                <div>
                  <dt className="text-xs uppercase tracking-wide text-slate-500">
                    Isolation required
                  </dt>
                  <dd className="mt-1 text-slate-800">
                    {engagementQuery.data.execution_policy.require_isolation
                      ? "Yes"
                      : "No"}
                  </dd>
                </div>
                <div>
                  <dt className="text-xs uppercase tracking-wide text-slate-500">
                    Autonomy gates
                  </dt>
                  <dd className="mt-1 text-slate-800">
                    {[
                      engagementQuery.data.autonomy_policy
                        ?.require_scope_expansion_approval !== false &&
                        "scope expansion",
                      engagementQuery.data.autonomy_policy
                        ?.require_intrusive_action_approval !== false &&
                        "intrusive actions",
                      engagementQuery.data.autonomy_policy
                        ?.require_report_release_approval &&
                        "report release",
                    ]
                      .filter(Boolean)
                      .join(", ") || "None (fully autonomous)"}
                  </dd>
                </div>
                <div>
                  <dt className="text-xs uppercase tracking-wide text-slate-500">
                    Created
                  </dt>
                  <dd className="mt-1 text-slate-800">
                    <time dateTime={engagementQuery.data.created_at}>
                      {formatDateTime(engagementQuery.data.created_at)}
                    </time>
                  </dd>
                </div>
                <div>
                  <dt className="text-xs uppercase tracking-wide text-slate-500">
                    Updated
                  </dt>
                  <dd className="mt-1 text-slate-800">
                    <time dateTime={engagementQuery.data.updated_at}>
                      {formatDateTime(engagementQuery.data.updated_at)}
                    </time>
                  </dd>
                </div>
              </dl>
            </Card>

            <ScopeRulesPanel slug={slug} />

            <div className="mt-6">
              <ReconExpansionPanel slug={slug} />
            </div>
          </div>

          <div className="mt-6">
            <TaskBoardPanel slug={slug} />
          </div>

          <div className="mt-6 grid gap-6 lg:grid-cols-2">
            <ActivityStreamPanel slug={slug} />
            <CollaborationWhiteboard slug={slug} />
          </div>

          <ConfirmDialog
            open={showArchiveConfirm}
            title="Archive engagement"
            description={`Archive "${engagementQuery.data.name}"? Archiving is a soft delete: the engagement status becomes ARCHIVED and the change is committed to Git and recorded in the audit trail.`}
            confirmLabel="Archive engagement"
            isPending={archiveEngagement.isPending}
            onConfirm={() => void handleConfirmArchive()}
            onCancel={() => setShowArchiveConfirm(false)}
          />
        </>
      )}
    </>
  );
}
