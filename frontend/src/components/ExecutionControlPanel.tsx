import { useState } from "react";

import {
  useExecutionStatus,
  useResumeExecution,
  useStopExecution,
} from "../hooks/useMetisQueries";
import { getErrorMessage } from "../lib/errors";
import { formatDateTime } from "../lib/format";
import { Button } from "./ui/Button";
import { Card } from "./ui/Card";
import { InlineAlert } from "./ui/StatePanels";
import { StatusBadge } from "./ui/StatusBadge";

interface ExecutionControlPanelProps {
  slug: string;
}

function formatWindow(window: {
  start: string;
  end: string;
  timezone: string;
  days?: string[];
}) {
  const days = window.days?.length ? ` ${window.days.join(",")}` : " daily";
  return `${window.start}-${window.end} ${window.timezone}${days}`;
}

export function ExecutionControlPanel({ slug }: ExecutionControlPanelProps) {
  const statusQuery = useExecutionStatus(slug);
  const stopExecution = useStopExecution(slug);
  const resumeExecution = useResumeExecution(slug);
  const [reason, setReason] = useState("");
  const [error, setError] = useState<string | null>(null);

  const status = statusQuery.data;

  async function handleStop() {
    setError(null);
    try {
      await stopExecution.mutateAsync(reason);
      setReason("");
    } catch (mutationError) {
      setError(getErrorMessage(mutationError));
    }
  }

  async function handleResume() {
    setError(null);
    try {
      await resumeExecution.mutateAsync(reason);
      setReason("");
    } catch (mutationError) {
      setError(getErrorMessage(mutationError));
    }
  }

  return (
    <Card
      title="Execution safety & throttling"
      description="Per-target limits, blackout windows, and operator stop/resume are enforced by the runtime policy layer."
      actions={
        status && (
          <StatusBadge
            value={status.stopped ? "EXECUTION STOPPED" : "RUNNING ALLOWED"}
            tone={status.stopped ? "danger" : "success"}
          />
        )
      }
    >
      {error && (
        <div className="mb-3">
          <InlineAlert message={error} />
        </div>
      )}
      {statusQuery.isLoading && (
        <p className="text-sm text-slate-500">Loading execution status…</p>
      )}
      {statusQuery.isError && (
        <p className="text-sm text-red-700">
          Could not load execution status:{" "}
          {getErrorMessage(statusQuery.error)}
        </p>
      )}
      {status && (
        <div className="space-y-4 text-sm">
          {status.stopped && (
            <div className="rounded-md border border-red-200 bg-red-50 p-3 text-red-900">
              <p className="font-medium">Execution is stopped</p>
              <p className="mt-1">
                New task claims and tool calls are blocked.{" "}
                {status.stop_reason}
              </p>
              <p className="mt-1 text-xs">
                Stopped
                {status.stopped_by ? ` by ${status.stopped_by}` : ""}
                {status.stopped_at
                  ? ` at ${formatDateTime(status.stopped_at)}`
                  : ""}
                .
              </p>
            </div>
          )}

          <div className="flex flex-wrap items-end gap-2">
            <div className="min-w-[16rem] flex-1">
              <label
                htmlFor="execution-control-reason"
                className="block text-xs font-medium text-slate-700"
              >
                {status.stopped ? "Resume rationale" : "Stop reason"}
              </label>
              <input
                id="execution-control-reason"
                type="text"
                value={reason}
                onChange={(event) => setReason(event.target.value)}
                placeholder={
                  status.stopped
                    ? "Why is it safe to resume?"
                    : "Why is execution being stopped?"
                }
                className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
              />
            </div>
            {status.stopped ? (
              <Button
                variant="primary"
                onClick={() => void handleResume()}
                disabled={resumeExecution.isPending}
              >
                {resumeExecution.isPending ? "Resuming…" : "Resume execution"}
              </Button>
            ) : (
              <Button
                variant="danger"
                onClick={() => void handleStop()}
                disabled={stopExecution.isPending}
              >
                {stopExecution.isPending
                  ? "Stopping…"
                  : "Emergency stop execution"}
              </Button>
            )}
          </div>

          <dl className="grid gap-3 sm:grid-cols-2">
            <div>
              <dt className="text-xs uppercase tracking-wide text-slate-500">
                Per-target rate limits
              </dt>
              <dd className="mt-1 text-slate-800">
                {status.limits.max_requests_per_second_per_target > 0
                  ? `${status.limits.max_requests_per_second_per_target}/s`
                  : "off"}{" "}
                ·{" "}
                {status.limits.max_requests_per_minute_per_target > 0
                  ? `${status.limits.max_requests_per_minute_per_target}/min`
                  : "off"}{" "}
                · min interval{" "}
                {status.limits.min_target_interval_ms > 0
                  ? `${status.limits.min_target_interval_ms}ms`
                  : "off"}
              </dd>
            </div>
            <div>
              <dt className="text-xs uppercase tracking-wide text-slate-500">
                Per-target concurrency
              </dt>
              <dd className="mt-1 text-slate-800">
                Tools{" "}
                {status.limits.max_concurrent_tool_calls_per_target > 0
                  ? status.limits.max_concurrent_tool_calls_per_target
                  : "unbounded"}{" "}
                · agent runs{" "}
                {status.limits.max_concurrent_agent_runs_per_target > 0
                  ? status.limits.max_concurrent_agent_runs_per_target
                  : "unbounded"}
              </dd>
            </div>
            <div>
              <dt className="text-xs uppercase tracking-wide text-slate-500">
                Blackout windows
              </dt>
              <dd className="mt-1 text-slate-800">
                {status.limits.blackout_windows.length > 0
                  ? status.limits.blackout_windows.map(formatWindow).join("; ")
                  : "None"}
              </dd>
            </div>
            <div>
              <dt className="text-xs uppercase tracking-wide text-slate-500">
                Active throttling
              </dt>
              <dd className="mt-1 text-slate-800">
                {status.throttling.active_blackout_window
                  ? `BLACKOUT ACTIVE (${formatWindow(status.throttling.active_blackout_window)})`
                  : status.throttling.enabled
                    ? "Enabled"
                    : "No limits configured"}
                {status.throttling.recent_blocked_count > 0 && (
                  <span className="block text-xs text-amber-800">
                    {status.throttling.recent_blocked_count} blocked call(s) in
                    the last hour
                    {status.throttling.last_blocked_reason
                      ? ` — ${status.throttling.last_blocked_reason}`
                      : ""}
                  </span>
                )}
              </dd>
            </div>
            <div>
              <dt className="text-xs uppercase tracking-wide text-slate-500">
                Active work
              </dt>
              <dd className="mt-1 text-slate-800">
                {status.active.agent_runs} agent run(s) ·{" "}
                {status.active.running_tool_invocations} tool call(s) ·{" "}
                {status.active.paused_tasks} paused task(s)
              </dd>
            </div>
          </dl>
        </div>
      )}
    </Card>
  );
}
