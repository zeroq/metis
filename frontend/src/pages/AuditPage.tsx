import { Link, useParams } from "react-router-dom";

import { Card } from "../components/ui/Card";
import {
  EmptyState,
  ErrorState,
  LoadingState,
} from "../components/ui/StatePanels";
import { PageHeader } from "../components/ui/StatusBadge";
import { useAuditEvents } from "../hooks/useMetisQueries";
import { getErrorMessage } from "../lib/errors";
import { formatDateTime } from "../lib/format";
import type { AuditEvent } from "../types/api";

export function AuditPage() {
  const { slug = "" } = useParams<{ slug: string }>();
  const auditQuery = useAuditEvents(slug);

  const auditEvents = auditQuery.data?.results ?? [];

  if (!slug) {
    return (
      <ErrorState
        title="Engagement not specified"
        message="Return to the engagement list and choose an engagement."
      />
    );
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
        title="Audit events"
        description="Persisted record of engagement and scope changes."
      />

      <div className="mt-6">
        <Card title="Audit events" description="Chronological audit trail.">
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
          {auditQuery.data && auditEvents.length === 0 && (
            <EmptyState
              title="No audit events recorded yet"
              description="Engagement and scope changes will appear here."
            />
          )}
          {auditEvents.length > 0 && (
            <ol className="space-y-3" aria-label="Audit events">
              {auditEvents.map((event: AuditEvent) => (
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
    </>
  );
}
