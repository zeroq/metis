import { Link } from "react-router-dom";

import { useEvents, useTasks } from "../hooks/useMetisQueries";
import { getErrorMessage } from "../lib/errors";
import { formatDateTime } from "../lib/format";
import { Card } from "./ui/Card";
import {
  EmptyState,
  ErrorState,
  LoadingState,
} from "./ui/StatePanels";
import { StatusBadge } from "./ui/StatusBadge";

interface CollaborationWhiteboardProps {
  slug: string;
}

export function CollaborationWhiteboard({ slug }: CollaborationWhiteboardProps) {
  const eventsQuery = useEvents(slug);
  const tasksQuery = useTasks(slug);

  if (eventsQuery.isLoading || tasksQuery.isLoading) {
    return (
      <Card title="Collaboration whiteboard">
        <LoadingState label="Loading collaboration state…" />
      </Card>
    );
  }

  if (eventsQuery.isError || tasksQuery.isError) {
    const retry = () => {
      void eventsQuery.refetch();
      void tasksQuery.refetch();
    };
    return (
      <Card title="Collaboration whiteboard">
        <ErrorState
          title="Could not load collaboration state"
          message={getErrorMessage(eventsQuery.error ?? tasksQuery.error)}
          onRetry={retry}
        />
      </Card>
    );
  }

  const events = eventsQuery.data?.results ?? [];
  const tasks = tasksQuery.data?.results ?? [];

  const observations = events.filter(
    (event) =>
      event.event_type.startsWith("observation.") ||
      event.payload.kind === "observation",
  );
  const validatedFindings = events.filter(
    (event) =>
      event.event_type === "finding.validated" ||
      event.event_type === "finding.confirmed",
  );
  const challenges = events.filter((event) =>
    event.event_type.includes("challenge"),
  );
  const evidenceEvents = events.filter((event) =>
    event.event_type.startsWith("evidence."),
  );
  const waitingTasks = tasks.filter(
    (task) =>
      task.status === "WAITING_FOR_INPUT" ||
      task.status === "WAITING_FOR_APPROVAL",
  );

  const hasAny =
    observations.length +
      validatedFindings.length +
      challenges.length +
      evidenceEvents.length +
      waitingTasks.length >
    0;

  return (
    <Card
      title="Collaboration whiteboard"
      description="Shared picture of observations, waiting work, supporting evidence, and challenges. Findings validation and messaging are introduced in later phases."
    >
      {!hasAny && (
        <EmptyState
          title="No collaboration signals yet"
          description="Observations, blocked tasks, evidence links, and challenges will surface here as the engagement progresses."
        />
      )}
      <div className="grid gap-4 md:grid-cols-2">
        {observations.length > 0 && (
          <section
            aria-label="Observations"
            className="rounded-md border-l-4 border-sky-500 bg-sky-50 p-3"
          >
            <h3 className="text-sm font-semibold text-sky-900">Observations</h3>
            <ul className="mt-2 space-y-2 text-sm text-slate-700">
              {observations.map((event) => (
                <li key={event.id}>
                  <span className="font-medium">
                    {typeof event.payload.title === "string"
                      ? event.payload.title
                      : event.event_type}
                  </span>{" "}
                  · {event.actor ?? "system"} ·{" "}
                  {formatDateTime(event.created_at)}
                </li>
              ))}
            </ul>
          </section>
        )}

        {waitingTasks.length > 0 && (
          <section
            aria-label="Blocked or waiting tasks"
            className="rounded-md border-l-4 border-amber-500 bg-amber-50 p-3"
          >
            <h3 className="text-sm font-semibold text-amber-900">
              Blocked / waiting tasks
            </h3>
            <ul className="mt-2 space-y-2 text-sm">
              {waitingTasks.map((task) => (
                <li key={task.id} className="flex flex-wrap items-center gap-2">
                  <Link
                    to={`/engagements/${encodeURIComponent(slug)}/tasks/${encodeURIComponent(task.id)}`}
                    className="text-sky-700 hover:underline"
                  >
                    {task.title}
                  </Link>
                  <StatusBadge value={task.status} />
                </li>
              ))}
            </ul>
          </section>
        )}

        {evidenceEvents.length > 0 && (
          <section
            aria-label="Evidence links"
            className="rounded-md border-l-4 border-emerald-500 bg-emerald-50 p-3"
          >
            <h3 className="text-sm font-semibold text-emerald-900">
              Evidence links
            </h3>
            <ul className="mt-2 space-y-2 text-sm text-slate-700">
              {evidenceEvents.map((event) => {
                const artifactId =
                  typeof event.payload.evidence_id === "string"
                    ? event.payload.evidence_id
                    : typeof event.payload.artifact_id === "string"
                      ? event.payload.artifact_id
                      : null;
                return (
                  <li key={event.id}>
                    <span className="font-mono text-xs">
                      {event.event_type}
                    </span>
                    {artifactId ? ` — artifact ${artifactId}` : ""}
                  </li>
                );
              })}
            </ul>
          </section>
        )}

        {challenges.length > 0 && (
          <section
            aria-label="Challenges"
            className="rounded-md border-l-4 border-red-500 bg-red-50 p-3"
          >
            <h3 className="text-sm font-semibold text-red-900">Challenges</h3>
            <ul className="mt-2 space-y-2 text-sm text-slate-700">
              {challenges.map((event) => (
                <li key={event.id}>
                  {event.event_type} · {event.actor ?? "system"}
                </li>
              ))}
            </ul>
          </section>
        )}

        {validatedFindings.length > 0 && (
          <section
            aria-label="Validated findings"
            className="rounded-md border-l-4 border-emerald-500 bg-emerald-50 p-3"
          >
            <h3 className="text-sm font-semibold text-emerald-900">
              Validated findings
            </h3>
            <ul className="mt-2 space-y-2 text-sm text-slate-700">
              {validatedFindings.map((event) => (
                <li key={event.id}>
                  {event.event_type} · {event.actor ?? "system"}
                </li>
              ))}
            </ul>
          </section>
        )}
      </div>
    </Card>
  );
}
