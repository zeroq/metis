import { useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";

import { ActivityStreamPanel } from "../components/ActivityStreamPanel";
import { AgentStatusPanel } from "../components/AgentStatusPanel";
import { CollaborationWhiteboard } from "../components/CollaborationWhiteboard";
import { ConfirmDialog } from "../components/ConfirmDialog";
import { AssessmentCoveragePanel } from "../components/AssessmentCoveragePanel";
import { ExecutionControlPanel } from "../components/ExecutionControlPanel";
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
  usePermanentlyDeleteEngagement,
} from "../hooks/useMetisQueries";
import { getErrorMessage } from "../lib/errors";
import { formatDateTime } from "../lib/format";

export function EngagementDetailPage() {
  const { slug = "" } = useParams<{ slug: string }>();
  const navigate = useNavigate();
  const engagementQuery = useEngagement(slug);
  const archiveEngagement = useArchiveEngagement();
  const permanentlyDeleteEngagement = usePermanentlyDeleteEngagement();

  const [showArchiveConfirm, setShowArchiveConfirm] = useState(false);
  const [archiveError, setArchiveError] = useState<string | null>(null);
  const [showDeleteConfirm, setShowDeleteConfirm] = useState(false);
  const [deleteConfirmation, setDeleteConfirmation] = useState("");
  const [deleteError, setDeleteError] = useState<string | null>(null);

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

  async function handleConfirmPermanentDelete() {
    setDeleteError(null);
    try {
      await permanentlyDeleteEngagement.mutateAsync({
        slug,
        confirmationSlug: deleteConfirmation,
      });
      setShowDeleteConfirm(false);
      setDeleteConfirmation("");
      navigate("/engagements");
    } catch (error) {
      setShowDeleteConfirm(false);
      setDeleteError(getErrorMessage(error));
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

      {(archiveError || deleteError) && (
        <div className="mb-4">
          <InlineAlert message={archiveError ?? deleteError ?? ""} />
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
                {engagementQuery.data.execution_stopped_at && (
                  <StatusBadge value="EXECUTION STOPPED" tone="danger" />
                )}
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
                <Button
                  variant="danger"
                  onClick={() => {
                    setDeleteError(null);
                    setDeleteConfirmation("");
                    setShowDeleteConfirm(true);
                  }}
                >
                  Delete permanently
                </Button>
              </>
            }
          />

          <div className="grid gap-6 xl:grid-cols-[minmax(0,1fr)_18rem]">
            <div className="min-w-0 space-y-6">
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
              </div>

              <ExecutionControlPanel slug={slug} />

              <ReconExpansionPanel slug={slug} />

              <AssessmentCoveragePanel slug={slug} />

              <TaskBoardPanel slug={slug} compact />

              <div className="grid gap-6 lg:grid-cols-2">
                <ActivityStreamPanel slug={slug} />
                <CollaborationWhiteboard slug={slug} />
              </div>
            </div>

            <aside className="min-w-0 xl:sticky xl:top-6 xl:self-start">
              <AgentStatusPanel slug={slug} />
            </aside>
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
          <ConfirmDialog
            open={showDeleteConfirm}
            title="Permanently delete engagement"
            description={`Permanently delete "${engagementQuery.data.name}"? This removes all findings, tasks, evidence files, audit history, and versioned engagement artifacts. This action cannot be undone. Active tasks, agent runs, pending approvals, and legal holds must be resolved first.`}
            confirmLabel="Delete permanently"
            isPending={permanentlyDeleteEngagement.isPending}
            confirmDisabled={deleteConfirmation !== engagementQuery.data.slug}
            onConfirm={() => void handleConfirmPermanentDelete()}
            onCancel={() => setShowDeleteConfirm(false)}
          >
            <label
              htmlFor="permanent-delete-confirmation"
              className="block text-sm font-medium text-slate-700"
            >
              Type{" "}
              <span className="font-mono">{engagementQuery.data.slug}</span> to
              confirm
            </label>
            <input
              id="permanent-delete-confirmation"
              type="text"
              autoComplete="off"
              value={deleteConfirmation}
              onChange={(event) => setDeleteConfirmation(event.target.value)}
              className="mt-1 w-full rounded border border-slate-300 px-3 py-2 font-mono text-sm text-slate-900 focus:border-red-500 focus:outline-none"
            />
          </ConfirmDialog>
        </>
      )}
    </>
  );
}
