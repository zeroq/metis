import { useState } from "react";
import { Link } from "react-router-dom";

import { ConfirmDialog } from "../components/ConfirmDialog";
import { Button } from "../components/ui/Button";
import { buttonClassName } from "../components/ui/buttonStyles";
import {
  EmptyState,
  ErrorState,
  InlineAlert,
  LoadingState,
} from "../components/ui/StatePanels";
import { PageHeader, StatusBadge } from "../components/ui/StatusBadge";
import {
  useEngagements,
  usePermanentlyDeleteEngagement,
} from "../hooks/useMetisQueries";
import { getErrorMessage } from "../lib/errors";
import { formatDateTime } from "../lib/format";

export function EngagementsPage() {
  const [page, setPage] = useState(1);
  const query = useEngagements(page);
  const permanentlyDelete = usePermanentlyDeleteEngagement();
  const [deleteTarget, setDeleteTarget] = useState<{
    slug: string;
    name: string;
  } | null>(null);
  const [deleteConfirmation, setDeleteConfirmation] = useState("");
  const [deleteError, setDeleteError] = useState<string | null>(null);

  async function handleConfirmDelete() {
    if (!deleteTarget) {
      return;
    }
    setDeleteError(null);
    try {
      await permanentlyDelete.mutateAsync({
        slug: deleteTarget.slug,
        confirmationSlug: deleteConfirmation,
      });
      setDeleteTarget(null);
      setDeleteConfirmation("");
    } catch (error) {
      setDeleteTarget(null);
      setDeleteError(getErrorMessage(error));
    }
  }

  return (
    <>
      <PageHeader
        title="Engagements"
        description="Authorized assessment engagements available to your account."
        actions={
          <>
            <Link to="/engagements/new" className={buttonClassName("primary")}>
              New engagement
            </Link>
            <Button
              variant="secondary"
              onClick={() => void query.refetch()}
              disabled={query.isFetching}
            >
              {query.isFetching ? "Refreshing…" : "Refresh"}
            </Button>
          </>
        }
      />

      {deleteError && (
        <div className="mb-4">
          <InlineAlert message={deleteError} />
        </div>
      )}

      {query.isLoading && <LoadingState label="Loading engagements…" />}
      {query.isError && (
        <ErrorState
          title="Could not load engagements"
          message={getErrorMessage(query.error)}
          onRetry={() => void query.refetch()}
        />
      )}
      {query.data && query.data.results.length === 0 && (
        <EmptyState
          title="No engagements yet"
          description="No engagements are visible to your account. Create an engagement you lead, or ask an engagement lead to add you as a member."
          action={
            <Link
              to="/engagements/new"
              className={buttonClassName("primary")}
            >
              Create first engagement
            </Link>
          }
        />
      )}
      {query.data && query.data.results.length > 0 && (
        <>
          <ul className="space-y-4" aria-label="Engagement list">
            {query.data.results.map((engagement) => (
              <li key={engagement.id}>
                <article className="rounded-lg border border-slate-200 bg-white p-5 shadow-sm">
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div>
                      <h2 className="text-lg font-semibold text-slate-900">
                        <Link
                          to={`/engagements/${encodeURIComponent(
                            engagement.slug,
                          )}`}
                          className="text-sky-800 hover:text-sky-950 hover:underline"
                        >
                          {engagement.name}
                        </Link>
                      </h2>
                      <p className="mt-0.5 font-mono text-xs text-slate-500">
                        {engagement.slug}
                      </p>
                    </div>
                    <div className="flex flex-wrap items-center gap-2">
                      <StatusBadge value={engagement.status} />
                      <Button
                        variant="danger"
                        onClick={() => {
                          setDeleteError(null);
                          setDeleteConfirmation("");
                          setDeleteTarget({
                            slug: engagement.slug,
                            name: engagement.name,
                          });
                        }}
                        aria-label={`Delete engagement ${engagement.name}`}
                      >
                        Delete permanently
                      </Button>
                    </div>
                  </div>
                  {engagement.description && (
                    <p className="mt-3 max-w-3xl text-sm text-slate-600">
                      {engagement.description}
                    </p>
                  )}
                  <dl className="mt-4 grid gap-3 text-sm sm:grid-cols-3">
                    <div>
                      <dt className="text-xs uppercase tracking-wide text-slate-500">
                        Allowed tools
                      </dt>
                      <dd className="mt-1 text-slate-800">
                        {engagement.allowed_tools.length > 0
                          ? engagement.allowed_tools.join(", ")
                          : "None"}
                      </dd>
                    </div>
                    <div>
                      <dt className="text-xs uppercase tracking-wide text-slate-500">
                        Isolation required
                      </dt>
                      <dd className="mt-1 text-slate-800">
                        {engagement.execution_policy.require_isolation
                          ? "Yes"
                          : "No"}
                      </dd>
                    </div>
                    <div>
                      <dt className="text-xs uppercase tracking-wide text-slate-500">
                        Updated
                      </dt>
                      <dd className="mt-1 text-slate-800">
                        <time dateTime={engagement.updated_at}>
                          {formatDateTime(engagement.updated_at)}
                        </time>
                      </dd>
                    </div>
                  </dl>
                </article>
              </li>
            ))}
          </ul>
          {(page > 1 || query.data.next) && (
            <nav
              aria-label="Engagement list pagination"
              className="mt-6 flex items-center justify-between gap-3"
            >
              <Button
                variant="secondary"
                onClick={() => setPage((current) => Math.max(1, current - 1))}
                disabled={page <= 1 || query.isFetching}
              >
                Previous
              </Button>
              <p className="text-sm text-slate-600">Page {page}</p>
              <Button
                variant="secondary"
                onClick={() => setPage((current) => current + 1)}
                disabled={!query.data.next || query.isFetching}
              >
                Next
              </Button>
            </nav>
          )}
        </>
      )}

      <ConfirmDialog
        open={deleteTarget !== null}
        title="Permanently delete engagement"
        description={
          deleteTarget
            ? `Permanently delete "${deleteTarget.name}"? This removes all findings, tasks, evidence files, audit history, and versioned engagement artifacts. This action cannot be undone. Active tasks, agent runs, pending approvals, and legal holds must be resolved first.`
            : undefined
        }
        confirmLabel="Delete permanently"
        isPending={permanentlyDelete.isPending}
        confirmDisabled={deleteConfirmation !== (deleteTarget?.slug ?? "")}
        onConfirm={() => void handleConfirmDelete()}
        onCancel={() => {
          setDeleteTarget(null);
          setDeleteConfirmation("");
        }}
      >
        {deleteTarget && (
          <>
            <label
              htmlFor="engagement-list-delete-confirmation"
              className="block text-sm font-medium text-slate-700"
            >
              Type{" "}
              <span className="font-mono">{deleteTarget.slug}</span> to confirm
            </label>
            <input
              id="engagement-list-delete-confirmation"
              type="text"
              autoComplete="off"
              value={deleteConfirmation}
              onChange={(event) => setDeleteConfirmation(event.target.value)}
              className="mt-1 w-full rounded border border-slate-300 px-3 py-2 font-mono text-sm text-slate-900 focus:border-red-500 focus:outline-none"
            />
          </>
        )}
      </ConfirmDialog>
    </>
  );
}
