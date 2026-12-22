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
  useApprovals,
  useCancelApproval,
  useCreateApproval,
  useDecideApproval,
} from "../hooks/useMetisQueries";
import { getErrorMessage } from "../lib/errors";
import { formatDateTime } from "../lib/format";
import type { ApprovalRequest } from "../types/api";

function splitList(value: string): string[] {
  return value
    .split(/[\n,]+/)
    .map((item) => item.trim())
    .filter(Boolean);
}

function approvalActionLabel(approval: ApprovalRequest): string {
  if (approval.action_type === "SCOPE_CHANGE") {
    const scope = approval.action.scope_change as
      | { target_kind?: string; pattern?: string }
      | undefined;
    return `Scope change: ${scope?.target_kind ?? "ALLOW"} ${scope?.pattern ?? approval.targets.join(", ")}`;
  }
  if (approval.action_type === "REPORT_RELEASE") {
    return `Report release: ${String(approval.action.report_id ?? "")}`;
  }
  if (approval.action_type === "HUMAN_ATTENTION") {
    return "Human attention required";
  }
  return approval.tool_id || approval.action_type;
}

function ApprovalCard({ slug, approval }: { slug: string; approval: ApprovalRequest }) {
  const decideApproval = useDecideApproval(slug);
  const cancelApproval = useCancelApproval(slug);
  const [rationale, setRationale] = useState("");
  const [error, setError] = useState<string | null>(null);

  async function handleDecision(decision: "APPROVED" | "DENIED") {
    setError(null);
    try {
      await decideApproval.mutateAsync({
        approvalId: approval.id,
        input: { decision, rationale },
      });
      setRationale("");
    } catch (submitError) {
      setError(getErrorMessage(submitError));
    }
  }

  async function handleCancel() {
    setError(null);
    try {
      await cancelApproval.mutateAsync(approval.id);
    } catch (submitError) {
      setError(getErrorMessage(submitError));
    }
  }

  return (
    <li className="rounded-md border border-slate-200 p-4">
      <div className="flex flex-wrap items-center gap-2">
        <span className="text-sm font-medium text-slate-900">
          {approvalActionLabel(approval)}
        </span>
        <span className="font-mono text-xs text-slate-500">
          {approval.action_type}
        </span>
        <StatusBadge value={approval.status} />
      </div>
      <p className="mt-1 text-sm text-slate-700">{approval.rationale}</p>
      {approval.expected_impact && (
        <p className="mt-1 text-xs text-slate-600">
          Expected impact: {approval.expected_impact}
        </p>
      )}
      <p className="mt-1 text-xs text-slate-500">
        Targets: {approval.targets.join(", ") || "none"} · requested by{" "}
        {approval.requested_by} · expires{" "}
        {formatDateTime(approval.expires_at)}
      </p>
      {Object.keys(approval.constraints ?? {}).length > 0 && (
        <p className="mt-1 text-xs text-slate-600">
          Constraints: {JSON.stringify(approval.constraints)}
        </p>
      )}
      <p className="mt-1 text-xs text-slate-500">
        Action fingerprint{" "}
        <span className="break-all font-mono">
          {approval.action_fingerprint}
        </span>
        {approval.task_id ? ` · task ${approval.task_id}` : ""}
        {approval.agent_run_id ? ` · agent run ${approval.agent_run_id}` : ""}
      </p>
      {approval.decision && (
        <p className="mt-1 text-xs text-slate-600">
          Decision: {approval.decision.decision} by {approval.decision.actor}
          {approval.decision.rationale
            ? ` — ${approval.decision.rationale}`
            : ""}
        </p>
      )}
      {error && (
        <div className="mt-3">
          <InlineAlert message={error} />
        </div>
      )}
      {approval.status === "PENDING" && (
        <div className="mt-3 space-y-2 rounded-md bg-slate-50 p-3">
          <label
            htmlFor={`approval-rationale-${approval.id}`}
            className="block text-xs font-medium text-slate-700"
          >
            Decision rationale
          </label>
          <input
            id={`approval-rationale-${approval.id}`}
            value={rationale}
            onChange={(event) => setRationale(event.target.value)}
            className="w-full rounded-md border border-slate-300 px-2 py-1.5 text-sm"
          />
          <div className="flex flex-wrap gap-2">
            <Button
              onClick={() => void handleDecision("APPROVED")}
              disabled={decideApproval.isPending}
            >
              Approve
            </Button>
            <Button
              variant="danger"
              onClick={() => void handleDecision("DENIED")}
              disabled={decideApproval.isPending}
            >
              Deny
            </Button>
            <Button
              variant="secondary"
              onClick={() => void handleCancel()}
              disabled={cancelApproval.isPending}
            >
              Cancel request
            </Button>
          </div>
        </div>
      )}
    </li>
  );
}

export function ApprovalsPage() {
  const { slug = "" } = useParams<{ slug: string }>();
  const approvalsQuery = useApprovals(slug);
  const createApproval = useCreateApproval(slug);

  const [toolId, setToolId] = useState("httpx");
  const [targets, setTargets] = useState("");
  const [args, setArgs] = useState("");
  const [rationale, setRationale] = useState("");
  const [expectedImpact, setExpectedImpact] = useState("");
  const [taskId, setTaskId] = useState("");
  const [error, setError] = useState<string | null>(null);

  const approvals = approvalsQuery.data?.results ?? [];

  async function handleCreate(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError(null);
    try {
      await createApproval.mutateAsync({
        tool_id: toolId,
        targets: splitList(targets),
        args: splitList(args),
        rationale,
        expected_impact: expectedImpact,
        task_id: taskId.trim() || null,
      });
      setTargets("");
      setArgs("");
      setRationale("");
      setExpectedImpact("");
      setTaskId("");
    } catch (submitError) {
      setError(getErrorMessage(submitError));
    }
  }

  if (!slug) {
    return (
      <ErrorState
        title="Engagement not specified"
        message="Choose an engagement before viewing approvals."
      />
    );
  }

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
        title="Approvals"
        description="Approval requests are bound to the exact tool, targets, and arguments; approving one action never authorizes another."
      />

      <Card
        title="Request approval"
        description="Pending approval moves a waiting task or agent run into WAITING_FOR_APPROVAL."
      >
        {error && (
          <div className="mb-3">
            <InlineAlert message={error} />
          </div>
        )}
        <form
          className="space-y-3"
          onSubmit={(event) => void handleCreate(event)}
        >
          <div className="grid gap-3 sm:grid-cols-2">
            <div>
              <label
                htmlFor="approval-tool"
                className="mb-1 block text-sm font-medium text-slate-700"
              >
                Tool ID
              </label>
              <input
                id="approval-tool"
                value={toolId}
                onChange={(event) => setToolId(event.target.value)}
                required
                className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
              />
            </div>
            <div>
              <label
                htmlFor="approval-task"
                className="mb-1 block text-sm font-medium text-slate-700"
              >
                Task ID (optional)
              </label>
              <input
                id="approval-task"
                value={taskId}
                onChange={(event) => setTaskId(event.target.value)}
                className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
              />
            </div>
          </div>
          <div>
            <label
              htmlFor="approval-targets"
              className="mb-1 block text-sm font-medium text-slate-700"
            >
              Targets
            </label>
            <input
              id="approval-targets"
              value={targets}
              onChange={(event) => setTargets(event.target.value)}
              required
              placeholder="https://app.example.local, https://api.example.local"
              className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
            />
          </div>
          <div>
            <label
              htmlFor="approval-args"
              className="mb-1 block text-sm font-medium text-slate-700"
            >
              Action arguments
            </label>
            <input
              id="approval-args"
              value={args}
              onChange={(event) => setArgs(event.target.value)}
              className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
            />
          </div>
          <div>
            <label
              htmlFor="approval-rationale-new"
              className="mb-1 block text-sm font-medium text-slate-700"
            >
              Rationale
            </label>
            <textarea
              id="approval-rationale-new"
              value={rationale}
              onChange={(event) => setRationale(event.target.value)}
              required
              rows={2}
              className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
            />
          </div>
          <div>
            <label
              htmlFor="approval-impact"
              className="mb-1 block text-sm font-medium text-slate-700"
            >
              Expected impact
            </label>
            <input
              id="approval-impact"
              value={expectedImpact}
              onChange={(event) => setExpectedImpact(event.target.value)}
              className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
            />
          </div>
          <Button type="submit" disabled={createApproval.isPending}>
            {createApproval.isPending ? "Requesting…" : "Request approval"}
          </Button>
        </form>
      </Card>

      <div className="mt-6">
        <Card title="Approval requests">
          {approvalsQuery.isLoading && (
            <LoadingState label="Loading approvals…" />
          )}
          {approvalsQuery.isError && (
            <ErrorState
              title="Could not load approvals"
              message={getErrorMessage(approvalsQuery.error)}
              onRetry={() => void approvalsQuery.refetch()}
            />
          )}
          {approvalsQuery.data && approvals.length === 0 && (
            <EmptyState
              title="No approval requests"
              description="Approval-gated tool executions appear here for human decision."
            />
          )}
          {approvals.length > 0 && (
            <ul className="space-y-4" aria-label="Approval requests">
              {approvals.map((approval) => (
                <ApprovalCard
                  key={approval.id}
                  slug={slug}
                  approval={approval}
                />
              ))}
            </ul>
          )}
        </Card>
      </div>
    </>
  );
}
