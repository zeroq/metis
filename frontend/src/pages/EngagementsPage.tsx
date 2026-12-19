import { useState } from "react";
import { Link } from "react-router-dom";

import { Button } from "../components/ui/Button";
import { buttonClassName } from "../components/ui/buttonStyles";
import {
  EmptyState,
  ErrorState,
  LoadingState,
} from "../components/ui/StatePanels";
import { PageHeader, StatusBadge } from "../components/ui/StatusBadge";
import { useEngagements } from "../hooks/useMetisQueries";
import { getErrorMessage } from "../lib/errors";
import { formatDateTime } from "../lib/format";

export function EngagementsPage() {
  const [page, setPage] = useState(1);
  const query = useEngagements(page);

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
                    <StatusBadge value={engagement.status} />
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
    </>
  );
}
