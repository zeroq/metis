import { useState } from "react";
import type { FormEvent } from "react";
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
  useMarkMessageRead,
  useMessageInbox,
  useMessageThread,
  useReplyToMessage,
} from "../hooks/useMetisQueries";
import { getErrorMessage } from "../lib/errors";
import { formatDateTime } from "../lib/format";
import type { AgentMessage } from "../types/api";

type InboxFilter = "all" | "unread" | "read";

function payloadText(message: AgentMessage): Array<[string, string]> {
  const preferred = [
    "question",
    "rationale",
    "summary",
    "challenge",
    "decision",
    "evidence_request",
    "action",
    "finding_id",
    "approval_id",
  ];
  const entries: Array<[string, string]> = [];
  const seen = new Set<string>();
  for (const key of preferred) {
    const value = message.payload[key];
    if (value !== undefined && value !== null && value !== "") {
      entries.push([
        key.replace(/_/g, " "),
        typeof value === "string" ? value : JSON.stringify(value),
      ]);
      seen.add(key);
    }
  }
  for (const [key, value] of Object.entries(message.payload)) {
    if (seen.has(key)) continue;
    entries.push([
      key.replace(/_/g, " "),
      typeof value === "string" ? value : JSON.stringify(value),
    ]);
  }
  return entries;
}

function ThreadPanel({
  slug,
  messageId,
}: {
  slug: string;
  messageId: string;
}) {
  const threadQuery = useMessageThread(slug, messageId);
  if (threadQuery.isLoading) {
    return <LoadingState label="Loading thread…" />;
  }
  if (threadQuery.isError) {
    return (
      <InlineAlert message={getErrorMessage(threadQuery.error)} />
    );
  }
  const messages = threadQuery.data?.messages ?? [];
  return (
    <ol className="mt-3 space-y-2 border-l-2 border-slate-200 pl-3">
      {messages.map((entry) => (
        <li key={entry.id} className="text-xs text-slate-700">
          <span className="font-medium">{entry.message_type}</span> from{" "}
          {entry.sender} ({entry.sender_type}) ·{" "}
          {formatDateTime(entry.created_at)}
          <pre className="mt-1 overflow-auto rounded bg-slate-50 p-2">
            {JSON.stringify(entry.payload, null, 2)}
          </pre>
        </li>
      ))}
    </ol>
  );
}

function InboxMessageCard({
  slug,
  message,
}: {
  slug: string;
  message: AgentMessage;
}) {
  const replyToMessage = useReplyToMessage(slug);
  const markRead = useMarkMessageRead(slug);
  const [decision, setDecision] = useState("");
  const [rationale, setRationale] = useState("");
  const [approvalId, setApprovalId] = useState(
    typeof message.payload.approval_id === "string"
      ? message.payload.approval_id
      : "",
  );
  const [error, setError] = useState<string | null>(null);
  const [showThread, setShowThread] = useState(false);

  const isApproval = message.message_type === "APPROVAL_REQUEST";

  async function handleReply(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError(null);
    try {
      const payload = isApproval
        ? {
            approval_id: approvalId,
            decision,
            rationale,
          }
        : {
            decision: decision.trim(),
            rationale: rationale.trim(),
          };
      await replyToMessage.mutateAsync({
        messageId: message.id,
        input: {
          payload,
          rationale: rationale.trim(),
          idempotency_key: `inbox-reply-${message.id}`,
        },
      });
      setDecision("");
      setRationale("");
    } catch (submitError) {
      setError(getErrorMessage(submitError));
    }
  }

  async function toggleRead() {
    setError(null);
    try {
      await markRead.mutateAsync({
        messageId: message.id,
        read: !message.is_read,
      });
    } catch (submitError) {
      setError(getErrorMessage(submitError));
    }
  }

  return (
    <li
      className={`rounded-md border p-4 ${
        message.is_read
          ? "border-slate-200 bg-white"
          : "border-sky-300 bg-sky-50"
      }`}
    >
      <div className="flex flex-wrap items-center gap-2">
        <StatusBadge value={message.message_type} />
        <StatusBadge value={message.is_read ? "READ" : "UNREAD"} />
        <span className="text-xs text-slate-500">
          from {message.sender} ({message.sender_type})
        </span>
        {message.recipient && (
          <span className="text-xs text-slate-500">
            → {message.recipient}
          </span>
        )}
        {message.recipient_role && (
          <span className="text-xs text-slate-500">
            → role {message.recipient_role}
          </span>
        )}
        <span className="text-xs text-slate-500">
          {formatDateTime(message.created_at)}
        </span>
        <Button
          variant="secondary"
          onClick={() => void toggleRead()}
          disabled={markRead.isPending}
        >
          {message.is_read ? "Mark unread" : "Mark read"}
        </Button>
      </div>

      <dl className="mt-2 grid gap-1 text-sm">
        {payloadText(message).map(([key, value]) => (
          <div key={key} className="flex flex-wrap gap-2">
            <dt className="font-medium capitalize text-slate-600">{key}:</dt>
            <dd className="text-slate-800">{value}</dd>
          </div>
        ))}
      </dl>

      <div className="mt-2 flex flex-wrap gap-3 text-xs">
        {message.task && (
          <Link
            to={`/engagements/${encodeURIComponent(slug)}/tasks/${encodeURIComponent(message.task.id)}`}
            className="text-sky-700 hover:underline"
          >
            Task: {message.task.title} ({message.task.status})
          </Link>
        )}
        {message.finding && (
          <Link
            to={`/engagements/${encodeURIComponent(slug)}/findings`}
            className="text-sky-700 hover:underline"
          >
            Finding: {message.finding.title} ({message.finding.severity} /{" "}
            {message.finding.status})
          </Link>
        )}
        {message.reply_count > 0 && (
          <button
            type="button"
            className="text-sky-700 hover:underline"
            onClick={() => setShowThread((current) => !current)}
          >
            {showThread ? "Hide" : "Show"} thread ({message.reply_count})
          </button>
        )}
      </div>

      {showThread && <ThreadPanel slug={slug} messageId={message.id} />}

      {error && (
        <div className="mt-3">
          <InlineAlert message={error} />
        </div>
      )}

      {message.can_reply && (
        <form
          className="mt-4 space-y-2 rounded-md bg-white p-3 ring-1 ring-slate-200"
          onSubmit={(event) => void handleReply(event)}
        >
          <p className="text-xs font-semibold uppercase tracking-wide text-slate-500">
            {isApproval ? "Approval reply" : "Structured human reply"}
          </p>
          {isApproval && (
            <div>
              <label
                htmlFor={`approval-id-${message.id}`}
                className="mb-1 block text-xs font-medium text-slate-700"
              >
                Approval request ID
              </label>
              <input
                id={`approval-id-${message.id}`}
                value={approvalId}
                onChange={(event) => setApprovalId(event.target.value)}
                required
                className="w-full rounded-md border border-slate-300 px-2 py-1.5 font-mono text-xs"
              />
            </div>
          )}
          <div>
            <label
              htmlFor={`decision-${message.id}`}
              className="mb-1 block text-xs font-medium text-slate-700"
            >
              Decision
            </label>
            {isApproval ? (
              <select
                id={`decision-${message.id}`}
                value={decision}
                onChange={(event) => setDecision(event.target.value)}
                required
                className="w-full rounded-md border border-slate-300 px-2 py-1.5 text-sm"
              >
                <option value="">Choose a decision…</option>
                <option value="APPROVED">APPROVED</option>
                <option value="DENIED">DENIED</option>
              </select>
            ) : (
              <input
                id={`decision-${message.id}`}
                value={decision}
                onChange={(event) => setDecision(event.target.value)}
                placeholder="e.g. proceed, provide evidence, confirm finding"
                required
                className="w-full rounded-md border border-slate-300 px-2 py-1.5 text-sm"
              />
            )}
          </div>
          <div>
            <label
              htmlFor={`rationale-${message.id}`}
              className="mb-1 block text-xs font-medium text-slate-700"
            >
              Rationale
            </label>
            <textarea
              id={`rationale-${message.id}`}
              value={rationale}
              onChange={(event) => setRationale(event.target.value)}
              required
              rows={2}
              className="w-full rounded-md border border-slate-300 px-2 py-1.5 text-sm"
            />
          </div>
          <Button type="submit" disabled={replyToMessage.isPending}>
            {replyToMessage.isPending ? "Sending reply…" : "Send reply"}
          </Button>
        </form>
      )}
    </li>
  );
}

export function InboxPage() {
  const { slug = "" } = useParams<{ slug: string }>();
  const [filter, setFilter] = useState<InboxFilter>("all");
  const inboxQuery = useMessageInbox(
    slug,
    filter === "all" ? undefined : filter,
  );

  if (!slug) {
    return (
      <ErrorState
        title="Engagement not specified"
        message="Choose an engagement before opening the inbox."
      />
    );
  }

  const messages = inboxQuery.data?.results ?? [];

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
        title="Human inbox"
        description="Questions, evidence requests, challenges, and approval requests raised by agents. Replies are validated and threaded against the originating message."
        actions={
          <span className="text-sm text-slate-700">
            Unread:{" "}
            <strong>{inboxQuery.data?.unread_count ?? 0}</strong>
          </span>
        }
      />

      <div className="mb-4 flex flex-wrap gap-2" role="group" aria-label="Inbox filter">
        {(["all", "unread", "read"] as InboxFilter[]).map((value) => (
          <Button
            key={value}
            variant={filter === value ? "primary" : "secondary"}
            onClick={() => setFilter(value)}
          >
            {value === "all" ? "All" : value === "unread" ? "Unread" : "Read"}
          </Button>
        ))}
      </div>

      <Card title="Actionable agent messages">
        {inboxQuery.isLoading && <LoadingState label="Loading inbox…" />}
        {inboxQuery.isError && (
          <ErrorState
            title="Could not load inbox"
            message={getErrorMessage(inboxQuery.error)}
            onRetry={() => void inboxQuery.refetch()}
          />
        )}
        {!inboxQuery.isLoading && !inboxQuery.isError && messages.length === 0 && (
          <EmptyState
            title="No actionable messages"
            description="Agent questions, evidence requests, challenges, and approval requests will appear here."
          />
        )}
        <ul className="space-y-3">
          {messages.map((message) => (
            <InboxMessageCard key={message.id} slug={slug} message={message} />
          ))}
        </ul>
      </Card>
    </>
  );
}
