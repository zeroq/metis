import { useEngagementSocket } from "../hooks/useEngagementSocket";
import { useEvents } from "../hooks/useMetisQueries";
import { getErrorMessage } from "../lib/errors";
import { formatDateTime } from "../lib/format";
import { Button } from "./ui/Button";
import { Card } from "./ui/Card";
import {
  EmptyState,
  ErrorState,
  InlineAlert,
  LoadingState,
} from "./ui/StatePanels";

interface ActivityStreamPanelProps {
  slug: string;
}

function eventSummary(eventType: string, payload: Record<string, unknown>) {
  const candidate = payload.summary;
  if (typeof candidate === "string" && candidate.trim()) {
    return candidate;
  }
  return eventType.replace(/[._]/g, " ");
}

export function ActivityStreamPanel({ slug }: ActivityStreamPanelProps) {
  const query = useEvents(slug);
  const { status, liveNotice, dismissNotice } = useEngagementSocket(slug);

  return (
    <Card
      title="Live activity stream"
      description="Durable, redacted engagement events. Live updates are notifications; the API remains the source of truth."
      actions={
        <>
          <span
            className="rounded-full bg-slate-100 px-2 py-0.5 text-xs font-medium text-slate-700"
            aria-label={`Connection status: ${status}`}
          >
            {status === "open"
              ? "Live"
              : status === "reconnecting"
                ? "Reconnecting"
                : status === "connecting"
                  ? "Connecting"
                  : "Offline"}
          </span>
          <Button
            variant="secondary"
            onClick={() => void query.refetch()}
            disabled={query.isFetching}
          >
            {query.isFetching ? "Refreshing…" : "Refresh"}
          </Button>
        </>
      }
    >
      {liveNotice && (
        <div className="mb-4 flex items-start justify-between gap-3">
          <div className="flex-1">
            <InlineAlert message={liveNotice} />
          </div>
          <Button variant="secondary" onClick={dismissNotice}>
            Dismiss
          </Button>
        </div>
      )}

      {query.isLoading && <LoadingState label="Loading activity stream…" />}
      {query.isError && (
        <ErrorState
          title="Could not load activity stream"
          message={getErrorMessage(query.error)}
          onRetry={() => void query.refetch()}
        />
      )}
      {query.data && query.data.results.length === 0 && (
        <EmptyState
          title="No activity yet"
          description="Events will appear here as operators and agents collaborate on this engagement."
        />
      )}
      {query.data && query.data.results.length > 0 && (
        <ol className="space-y-3" aria-label="Activity events">
          {query.data.results.map((event) => (
            <li key={event.id} className="border-l-2 border-slate-200 pl-3">
              <p className="text-sm text-slate-900">
                {eventSummary(event.event_type, event.payload)}
              </p>
              <p className="mt-0.5 text-xs text-slate-500">
                {event.actor ?? "system"} ·{" "}
                <time dateTime={event.created_at}>
                  {formatDateTime(event.created_at)}
                </time>{" "}
                · <span className="font-mono">{event.event_type}</span>
                {event.correlation_id
                  ? ` · correlation ${event.correlation_id}`
                  : ""}
              </p>
            </li>
          ))}
        </ol>
      )}
    </Card>
  );
}
