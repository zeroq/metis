import { useState } from "react";
import { Link, useParams } from "react-router-dom";

import { ActivityStreamPanel } from "../components/ActivityStreamPanel";
import { CollaborationWhiteboard } from "../components/CollaborationWhiteboard";
import { ConfirmDialog } from "../components/ConfirmDialog";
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
  useAuditEvents,
  useEngagement,
} from "../hooks/useMetisQueries";
import { getErrorMessage } from "../lib/errors";
import { formatDateTime } from "../lib/format";

export function EngagementDetailPage() {
  const { slug = "" } = useParams<{ slug: string }>();
  const engagementQuery = useEngagement(slug);
  const auditQuery = useAuditEvents(slug);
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
          </div>

          <div className="mt-6">
            <TaskBoardPanel slug={slug} />
          </div>

          <div className="mt-6 grid gap-6 lg:grid-cols-2">
            <ActivityStreamPanel slug={slug} />
            <CollaborationWhiteboard slug={slug} />
          </div>

          <div className="mt-6">
            <Card
              title="Audit events"
              description="Persisted record of engagement and scope changes."
            >
              {auditQuery.isLoading && (
                <LoadingState label="Loading audit events…" />
              )}
              {auditQuery.isError && (
                <ErrorState
                  title="Could not load audit events"
                  message={getErrorMessage(auditQuery.error)}
                  onRetry={() => void auditQuery.refetch()}
                />
              )}
              {auditQuery.data && auditQuery.data.results.length === 0 && (
                <p className="text-sm text-slate-600">
                  No audit events recorded yet.
                </p>
              )}
              {auditQuery.data && auditQuery.data.results.length > 0 && (
                <ol className="space-y-3" aria-label="Audit events">
                  {auditQuery.data.results.map((event) => (
                    <li
                      key={event.id}
                      className="border-l-2 border-slate-200 pl-3"
                    >
                      <p className="text-sm text-slate-900">{event.summary}</p>
                      {event.rationale && (
                        <p className="mt-1 text-xs text-slate-600">
                          Rationale: {event.rationale}
                        </p>
                      )}
                      <p className="mt-0.5 text-xs text-slate-500">
                        {event.actor ?? "system"} ·{" "}
                        <time dateTime={event.created_at}>
                          {formatDateTime(event.created_at)}
                        </time>{" "}
                        · {event.action}
                        {event.correlation_id
                          ? ` · correlation ${event.correlation_id}`
                          : ""}
                      </p>
                    </li>
                  ))}
                </ol>
              )}
            </Card>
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
