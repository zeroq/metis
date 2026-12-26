import { useState } from "react";
import { Link, useParams } from "react-router-dom";

import { Button } from "../components/ui/Button";
import { Card } from "../components/ui/Card";
import {
  EmptyState,
  ErrorState,
  InlineAlert,
  LoadingState,
} from "../components/ui/StatePanels";
import { PageHeader, StatusBadge } from "../components/ui/StatusBadge";
import {
  useConflicts,
  useCreateMessage,
  useCreatePlan,
  useMessageRoutes,
  useMessages,
  useOrchestrationDecisions,
  usePlans,
  useResolveConflict,
} from "../hooks/useMetisQueries";
import { getErrorMessage } from "../lib/errors";
import { formatDateTime } from "../lib/format";
import type { AgentMessage, Conflict } from "../types/api";

const MESSAGE_TYPES = [
  "OBSERVATION",
  "QUESTION",
  "EVIDENCE_REQUEST",
  "TASK_ASSIGNMENT",
  "TASK_STATUS",
  "FINDING_CREATED",
  "FINDING_UPDATED",
  "CHALLENGE",
  "VALIDATION_RESULT",
  "DECISION",
  "APPROVAL_REQUEST",
  "APPROVAL_RESULT",
];

const RECIPIENT_TYPES = ["BROADCAST", "AGENT", "ROLE", "HUMAN", "ENGAGEMENT"];

function splitList(value: string): string[] {
  return value
    .split(/[\n,]+/)
    .map((item) => item.trim())
    .filter(Boolean);
}

interface ObservationGroup {
  key: string;
  toolId: string;
  toolVersion: string;
  messages: AgentMessage[];
}

type MessageEntry =
  | { kind: "single"; message: AgentMessage }
  | { kind: "observations"; group: ObservationGroup };

function groupMessages(messages: AgentMessage[]): MessageEntry[] {
  const entries: MessageEntry[] = [];
  const groups = new Map<string, ObservationGroup>();
  for (const message of messages) {
    if (message.message_type === "OBSERVATION") {
      const provenance = message.payload?.provenance;
      if (
        provenance &&
        typeof provenance === "object" &&
        !Array.isArray(provenance)
      ) {
        const details = provenance as Record<string, unknown>;
        const invocationId =
          typeof details.invocation_id === "string"
            ? details.invocation_id
            : "";
        const toolId =
          typeof details.tool_id === "string" ? details.tool_id : "";
        if (invocationId && toolId) {
          let group = groups.get(invocationId);
          if (!group) {
            group = {
              key: invocationId,
              toolId,
              toolVersion:
                typeof details.tool_version === "string"
                  ? details.tool_version
                  : "",
              messages: [],
            };
            groups.set(invocationId, group);
            entries.push({ kind: "observations", group });
          }
          group.messages.push(message);
          continue;
        }
      }
    }
    entries.push({ kind: "single", message });
  }
  return entries;
}

function observationSummary(message: AgentMessage): string {
  const summary = message.payload?.summary;
  return typeof summary === "string" && summary.trim()
    ? summary
    : message.message_type;
}

function MessageRoutes({ message }: { message: AgentMessage }) {
  if (message.routes.length === 0) {
    return null;
  }
  return (
    <ul className="mt-2 flex flex-wrap gap-2 text-xs">
      {message.routes.map((route) => (
        <li
          key={route.id}
          className="rounded bg-sky-50 px-2 py-0.5 text-sky-800"
        >
          {route.recipient_type}:{route.recipient} · {route.status}
        </li>
      ))}
    </ul>
  );
}

function ConflictCard({
  slug,
  conflict,
}: {
  slug: string;
  conflict: Conflict;
}) {
  const resolveConflict = useResolveConflict(slug);
  const [resolution, setResolution] = useState("");
  const [rationale, setRationale] = useState("");
  const [error, setError] = useState<string | null>(null);

  async function handleResolve(status: "RESOLVED" | "DISMISSED") {
    setError(null);
    try {
      await resolveConflict.mutateAsync({
        conflictId: conflict.id,
        input: { resolution, status, rationale },
      });
      setResolution("");
      setRationale("");
    } catch (submitError) {
      setError(getErrorMessage(submitError));
    }
  }

  return (
    <li className="rounded-md border border-slate-200 p-4">
      <div className="flex flex-wrap items-center gap-2">
        <span className="text-sm font-medium text-slate-900">
          {conflict.kind}
        </span>
        <StatusBadge value={conflict.status} />
        <span className="text-xs text-slate-500">
          {formatDateTime(conflict.created_at)}
        </span>
      </div>
      <p className="mt-1 text-sm text-slate-700">{conflict.summary}</p>
      {conflict.finding_id && (
        <p className="mt-1 text-xs text-slate-500">
          Finding: <span className="font-mono">{conflict.finding_id}</span>
        </p>
      )}
      {conflict.escalation_approval_id && (
        <p className="mt-1 text-xs text-slate-500">
          Escalated as human attention approval{" "}
          <span className="font-mono">{conflict.escalation_approval_id}</span>
        </p>
      )}
      {conflict.resolution && (
        <p className="mt-1 text-xs text-slate-600">
          Resolution: {conflict.resolution}
          {conflict.resolved_by ? ` — by ${conflict.resolved_by}` : ""}
        </p>
      )}
      {error && (
        <div className="mt-3">
          <InlineAlert message={error} />
        </div>
      )}
      {(conflict.status === "OPEN" || conflict.status === "ACKNOWLEDGED") && (
        <div className="mt-3 space-y-2 rounded-md bg-slate-50 p-3">
          <label
            htmlFor={`conflict-resolution-${conflict.id}`}
            className="block text-xs font-medium text-slate-700"
          >
            Resolution
          </label>
          <input
            id={`conflict-resolution-${conflict.id}`}
            value={resolution}
            onChange={(event) => setResolution(event.target.value)}
            className="w-full rounded-md border border-slate-300 px-2 py-1.5 text-sm"
          />
          <label
            htmlFor={`conflict-rationale-${conflict.id}`}
            className="block text-xs font-medium text-slate-700"
          >
            Resolution rationale
          </label>
          <input
            id={`conflict-rationale-${conflict.id}`}
            value={rationale}
            onChange={(event) => setRationale(event.target.value)}
            className="w-full rounded-md border border-slate-300 px-2 py-1.5 text-sm"
          />
          <div className="flex flex-wrap gap-2">
            <Button
              disabled={resolveConflict.isPending || !resolution.trim()}
              onClick={() => void handleResolve("RESOLVED")}
            >
              Resolve conflict
            </Button>
            <Button
              variant="secondary"
              disabled={resolveConflict.isPending || !resolution.trim()}
              onClick={() => void handleResolve("DISMISSED")}
            >
              Dismiss conflict
            </Button>
          </div>
        </div>
      )}
    </li>
  );
}

export function CollaborationPage() {
  const { slug = "" } = useParams<{ slug: string }>();
  const messagesQuery = useMessages(slug);
  const routesQuery = useMessageRoutes(slug);
  const plansQuery = usePlans(slug);
  const conflictsQuery = useConflicts(slug);
  const decisionsQuery = useOrchestrationDecisions(slug);
  const createMessage = useCreateMessage(slug);
  const createPlan = useCreatePlan(slug);

  const [messageType, setMessageType] = useState("QUESTION");
  const [recipientType, setRecipientType] = useState("ROLE");
  const [recipient, setRecipient] = useState("");
  const [recipientRole, setRecipientRole] = useState("reviewer");
  const [threadId, setThreadId] = useState("");
  const [mentions, setMentions] = useState("");
  const [payloadText, setPayloadText] = useState("{}");
  const [messageError, setMessageError] = useState<string | null>(null);

  const [objective, setObjective] = useState("");
  const [stepsText, setStepsText] = useState(
    '[{"key":"recon","title":"Recon","assigned_agent":"recon-agent","requires_approval":false}]',
  );
  const [planError, setPlanError] = useState<string | null>(null);

  if (!slug) {
    return (
      <ErrorState
        title="Engagement not specified"
        message="Choose an engagement before viewing collaboration routing."
      />
    );
  }

  async function handleMessageSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setMessageError(null);
    let payload: Record<string, unknown>;
    try {
      const parsed = JSON.parse(payloadText || "{}") as unknown;
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        throw new Error("Payload must be a JSON object.");
      }
      payload = parsed as Record<string, unknown>;
    } catch (parseError) {
      setMessageError(
        parseError instanceof Error
          ? parseError.message
          : "Invalid JSON payload.",
      );
      return;
    }
    try {
      await createMessage.mutateAsync({
        message_type: messageType,
        payload,
        recipient_type: recipientType as
          "BROADCAST" | "AGENT" | "ROLE" | "HUMAN" | "ENGAGEMENT",
        recipient,
        recipient_role: recipientRole,
        thread_id: threadId,
        mentions: splitList(mentions),
      });
      setPayloadText("{}");
      setRecipient("");
      setThreadId("");
      setMentions("");
    } catch (error) {
      setMessageError(getErrorMessage(error));
    }
  }

  async function handlePlanSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setPlanError(null);
    let steps: unknown;
    try {
      steps = JSON.parse(stepsText);
      if (!Array.isArray(steps)) {
        throw new Error("Plan steps must be a JSON array.");
      }
    } catch (parseError) {
      setPlanError(
        parseError instanceof Error ? parseError.message : "Invalid plan JSON.",
      );
      return;
    }
    try {
      await createPlan.mutateAsync({
        objective,
        steps: steps as Parameters<typeof createPlan.mutateAsync>[0]["steps"],
      });
      setObjective("");
    } catch (error) {
      setPlanError(getErrorMessage(error));
    }
  }

  const messages = messagesQuery.data?.results ?? [];
  const routes = routesQuery.data?.results ?? [];
  const plans = plansQuery.data?.results ?? [];
  const conflicts = conflictsQuery.data?.results ?? [];
  const decisions = decisionsQuery.data?.results ?? [];

  return (
    <>
      <p className="mb-3 text-sm">
        <Link
          to={`/engagements/${encodeURIComponent(slug)}`}
          className="text-sky-700 hover:underline"
        >
          ← Back to engagement
        </Link>
      </p>
      <PageHeader
        title="Collaboration routing & planning"
        description="Structured agent messages with recipient routing, dependency-aware plans, conflict escalation, and orchestration decisions."
      />

      <div className="grid gap-6 lg:grid-cols-2">
        <Card
          title="Send structured message"
          description="Messages route to agents, roles, humans, threads, or mentions and are persisted with their routing log."
        >
          {messageError && (
            <div className="mb-3">
              <InlineAlert message={messageError} />
            </div>
          )}
          <form
            className="space-y-3"
            onSubmit={(event) => void handleMessageSubmit(event)}
          >
            <div className="grid gap-3 sm:grid-cols-2">
              <div>
                <label
                  htmlFor="message-type"
                  className="mb-1 block text-sm font-medium text-slate-700"
                >
                  Message type
                </label>
                <select
                  id="message-type"
                  value={messageType}
                  onChange={(event) => setMessageType(event.target.value)}
                  className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
                >
                  {MESSAGE_TYPES.map((type) => (
                    <option key={type} value={type}>
                      {type}
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label
                  htmlFor="message-recipient-type"
                  className="mb-1 block text-sm font-medium text-slate-700"
                >
                  Recipient type
                </label>
                <select
                  id="message-recipient-type"
                  value={recipientType}
                  onChange={(event) => setRecipientType(event.target.value)}
                  className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
                >
                  {RECIPIENT_TYPES.map((type) => (
                    <option key={type} value={type}>
                      {type}
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label
                  htmlFor="message-recipient-role"
                  className="mb-1 block text-sm font-medium text-slate-700"
                >
                  Recipient role
                </label>
                <input
                  id="message-recipient-role"
                  value={recipientRole}
                  onChange={(event) => setRecipientRole(event.target.value)}
                  placeholder="reviewer"
                  className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
                />
              </div>
              <div>
                <label
                  htmlFor="message-recipient"
                  className="mb-1 block text-sm font-medium text-slate-700"
                >
                  Recipient (agent or human)
                </label>
                <input
                  id="message-recipient"
                  value={recipient}
                  onChange={(event) => setRecipient(event.target.value)}
                  placeholder="validation-agent"
                  className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
                />
              </div>
              <div>
                <label
                  htmlFor="message-thread"
                  className="mb-1 block text-sm font-medium text-slate-700"
                >
                  Thread ID
                </label>
                <input
                  id="message-thread"
                  value={threadId}
                  onChange={(event) => setThreadId(event.target.value)}
                  className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
                />
              </div>
              <div>
                <label
                  htmlFor="message-mentions"
                  className="mb-1 block text-sm font-medium text-slate-700"
                >
                  Mentions
                </label>
                <input
                  id="message-mentions"
                  value={mentions}
                  onChange={(event) => setMentions(event.target.value)}
                  placeholder="@validation, @reviewer"
                  className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
                />
              </div>
            </div>
            <div>
              <label
                htmlFor="message-payload"
                className="mb-1 block text-sm font-medium text-slate-700"
              >
                Payload (JSON)
              </label>
              <textarea
                id="message-payload"
                value={payloadText}
                onChange={(event) => setPayloadText(event.target.value)}
                rows={3}
                className="w-full rounded-md border border-slate-300 px-3 py-2 font-mono text-xs"
              />
            </div>
            <Button type="submit" disabled={createMessage.isPending}>
              Send message
            </Button>
          </form>
        </Card>

        <Card
          title="Create engagement plan"
          description="Plan steps materialize dependency-aware tasks and approval checkpoints idempotently."
        >
          {planError && (
            <div className="mb-3">
              <InlineAlert message={planError} />
            </div>
          )}
          <form
            className="space-y-3"
            onSubmit={(event) => void handlePlanSubmit(event)}
          >
            <div>
              <label
                htmlFor="plan-objective"
                className="mb-1 block text-sm font-medium text-slate-700"
              >
                Plan objective
              </label>
              <input
                id="plan-objective"
                value={objective}
                onChange={(event) => setObjective(event.target.value)}
                required
                className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
              />
            </div>
            <div>
              <label
                htmlFor="plan-steps"
                className="mb-1 block text-sm font-medium text-slate-700"
              >
                Plan steps (JSON)
              </label>
              <textarea
                id="plan-steps"
                value={stepsText}
                onChange={(event) => setStepsText(event.target.value)}
                rows={5}
                className="w-full rounded-md border border-slate-300 px-3 py-2 font-mono text-xs"
              />
            </div>
            <Button type="submit" disabled={createPlan.isPending}>
              Create plan
            </Button>
          </form>
        </Card>
      </div>

      <div className="mt-6 grid gap-6 lg:grid-cols-2">
        <Card title="Messages">
          {messagesQuery.isLoading && (
            <LoadingState label="Loading messages…" />
          )}
          {messagesQuery.isError && (
            <ErrorState
              title="Could not load messages"
              message={getErrorMessage(messagesQuery.error)}
              onRetry={() => void messagesQuery.refetch()}
            />
          )}
          {!messagesQuery.isLoading && messages.length === 0 && (
            <EmptyState
              title="No messages yet"
              description="Agent observations, questions, challenges, and decisions will appear here."
            />
          )}
          <ul aria-label="Collaboration messages" className="space-y-3">
            {groupMessages(messages).map((entry) => {
              if (entry.kind === "single") {
                const message = entry.message;
                return (
                  <li
                    key={message.id}
                    className="rounded-md border border-slate-200 p-3 text-sm"
                  >
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-medium text-slate-900">
                        {message.message_type}
                      </span>
                      <span className="text-xs text-slate-500">
                        from {message.sender} ({message.sender_type})
                      </span>
                      {message.recipient_role && (
                        <span className="text-xs text-slate-500">
                          → role {message.recipient_role}
                        </span>
                      )}
                      {message.recipient && (
                        <span className="text-xs text-slate-500">
                          → {message.recipient}
                        </span>
                      )}
                      {message.thread_id && (
                        <span className="font-mono text-xs text-slate-500">
                          thread {message.thread_id}
                        </span>
                      )}
                      <span className="text-xs text-slate-500">
                        {formatDateTime(message.created_at)}
                      </span>
                    </div>
                    <pre className="mt-2 overflow-auto rounded bg-slate-50 p-2 text-xs text-slate-700">
                      {JSON.stringify(message.payload, null, 2)}
                    </pre>
                    <MessageRoutes message={message} />
                  </li>
                );
              }
              const { group } = entry;
              const first = group.messages[0];
              return (
                <li
                  key={group.key}
                  className="rounded-md border border-slate-200 p-3 text-sm"
                >
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-medium text-slate-900">
                      OBSERVATION
                    </span>
                    <span
                      className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-xs text-slate-700"
                      title={`Observation source: ${group.toolId}${
                        group.toolVersion ? ` ${group.toolVersion}` : ""
                      }`}
                    >
                      {group.toolId}
                    </span>
                    <span className="text-xs text-slate-500">
                      from {first.sender} ({first.sender_type})
                    </span>
                    <span className="text-xs text-slate-500">
                      {group.messages.length} observation
                      {group.messages.length === 1 ? "" : "s"}
                    </span>
                    {first.thread_id && (
                      <span className="font-mono text-xs text-slate-500">
                        thread {first.thread_id}
                      </span>
                    )}
                    <span className="text-xs text-slate-500">
                      {formatDateTime(first.created_at)}
                    </span>
                  </div>
                  <ul className="mt-2 space-y-2">
                    {group.messages.map((message) => (
                      <li
                        key={message.id}
                        className="rounded bg-slate-50 p-2 text-xs"
                      >
                        <div className="text-slate-700">
                          {observationSummary(message)}
                        </div>
                        <details className="mt-1">
                          <summary className="cursor-pointer text-sky-700">
                            Payload
                          </summary>
                          <pre className="mt-1 overflow-auto rounded bg-white p-2 text-xs text-slate-700">
                            {JSON.stringify(message.payload, null, 2)}
                          </pre>
                        </details>
                        <MessageRoutes message={message} />
                      </li>
                    ))}
                  </ul>
                </li>
              );
            })}
          </ul>
        </Card>

        <Card title="Conflicts">
          {conflictsQuery.isLoading && (
            <LoadingState label="Loading conflicts…" />
          )}
          {conflictsQuery.isError && (
            <ErrorState
              title="Could not load conflicts"
              message={getErrorMessage(conflictsQuery.error)}
              onRetry={() => void conflictsQuery.refetch()}
            />
          )}
          {!conflictsQuery.isLoading && conflicts.length === 0 && (
            <EmptyState
              title="No conflicting observations"
              description="Contradictory validation results and challenges escalate here for resolution."
            />
          )}
          <ul className="space-y-3">
            {conflicts.map((conflict) => (
              <ConflictCard key={conflict.id} slug={slug} conflict={conflict} />
            ))}
          </ul>
        </Card>
      </div>

      <div className="mt-6 grid gap-6 lg:grid-cols-2">
        <Card title="Plans">
          {plansQuery.isLoading && <LoadingState label="Loading plans…" />}
          {plansQuery.isError && (
            <ErrorState
              title="Could not load plans"
              message={getErrorMessage(plansQuery.error)}
              onRetry={() => void plansQuery.refetch()}
            />
          )}
          {!plansQuery.isLoading && plans.length === 0 && (
            <EmptyState
              title="No plans yet"
              description="Create a plan to materialize dependency-aware tasks and approval checkpoints."
            />
          )}
          <ul className="space-y-3">
            {plans.map((plan) => (
              <li
                key={plan.id}
                className="rounded-md border border-slate-200 p-3"
              >
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-sm font-medium text-slate-900">
                    {plan.objective}
                  </span>
                  <StatusBadge value={plan.status} />
                  <span className="text-xs text-slate-500">
                    by {plan.created_by ?? "system"}
                  </span>
                </div>
                <ol className="mt-2 space-y-1 text-xs text-slate-700">
                  {plan.steps.map((step) => (
                    <li
                      key={step.id}
                      className="flex flex-wrap items-center gap-2"
                    >
                      <span className="font-mono">{step.key}</span>
                      <span>{step.title}</span>
                      <span className="text-slate-500">
                        ({step.assigned_agent}
                        {step.depends_on_keys.length > 0
                          ? ` after ${step.depends_on_keys.join(", ")}`
                          : ""}
                        )
                      </span>
                      <StatusBadge value={step.status} />
                      {step.requires_approval && (
                        <span className="text-amber-700">approval gate</span>
                      )}
                      {step.task_id && (
                        <Link
                          to={`/engagements/${encodeURIComponent(slug)}/tasks/${encodeURIComponent(step.task_id)}`}
                          className="text-sky-700 hover:underline"
                        >
                          task {step.task_status ?? step.task_id}
                        </Link>
                      )}
                    </li>
                  ))}
                </ol>
              </li>
            ))}
          </ul>
        </Card>

        <Card title="Message routing log">
          {routesQuery.isLoading && <LoadingState label="Loading routes…" />}
          {routesQuery.isError && (
            <ErrorState
              title="Could not load routing log"
              message={getErrorMessage(routesQuery.error)}
              onRetry={() => void routesQuery.refetch()}
            />
          )}
          {!routesQuery.isLoading && routes.length === 0 && (
            <EmptyState
              title="No routes yet"
              description="Routes are recorded when messages target roles, agents, humans, mentions, or threads."
            />
          )}
          <ul className="space-y-2 text-xs text-slate-700">
            {routes.map((route) => (
              <li
                key={route.id}
                className="rounded border border-slate-100 p-2"
              >
                <span className="font-medium">
                  {route.recipient_type}:{route.recipient}
                </span>{" "}
                <StatusBadge value={route.status} /> {route.reason}
                <span className="ml-1 text-slate-500">
                  · {formatDateTime(route.created_at)}
                </span>
              </li>
            ))}
          </ul>
        </Card>
      </div>

      <div className="mt-6">
        <Card title="Orchestration decisions">
          {decisionsQuery.isLoading && (
            <LoadingState label="Loading orchestration decisions…" />
          )}
          {decisionsQuery.isError && (
            <ErrorState
              title="Could not load orchestration decisions"
              message={getErrorMessage(decisionsQuery.error)}
              onRetry={() => void decisionsQuery.refetch()}
            />
          )}
          {!decisionsQuery.isLoading && decisions.length === 0 && (
            <EmptyState
              title="No orchestration decisions yet"
              description="The orchestrator records why each transition occurred here."
            />
          )}
          <ul className="divide-y divide-slate-100 text-sm">
            {decisions.map((decision) => (
              <li key={decision.id} className="py-2">
                <span className="font-medium text-slate-900">
                  {decision.action}
                </span>{" "}
                <span className="text-xs text-slate-500">
                  {formatDateTime(decision.created_at)}
                </span>
                <p className="text-xs text-slate-600">{decision.rationale}</p>
              </li>
            ))}
          </ul>
        </Card>
      </div>
    </>
  );
}
