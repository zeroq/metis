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
  useAgentBudget,
  useAgentObservability,
  useAgentRun,
  useAgentRuns,
  useCancelAgentRun,
  useRequeueAgentRun,
  useUpdateAgentBudget,
} from "../hooks/useMetisQueries";
import { getErrorMessage } from "../lib/errors";
import { formatDateTime } from "../lib/format";

export function AgentRunsPage() {
  const { slug = "" } = useParams<{ slug: string }>();
  const observabilityQuery = useAgentObservability(slug);
  const budgetQuery = useAgentBudget(slug);
  const runsQuery = useAgentRuns(slug, {}, { refetchInterval: 5000 });
  const updateBudget = useUpdateAgentBudget(slug);
  const cancelRun = useCancelAgentRun(slug);
  const requeueRun = useRequeueAgentRun(slug);

  const [selectedRunId, setSelectedRunId] = useState<string | null>(null);
  const [rationale, setRationale] = useState("");
  const [actionError, setActionError] = useState<string | null>(null);

  const [tokenBudget, setTokenBudget] = useState<string>("");
  const [costBudget, setCostBudget] = useState<string>("");
  const [threshold, setThreshold] = useState<string>("80");
  const [hardStop, setHardStop] = useState<boolean>(true);
  const [budgetRationale, setBudgetRationale] = useState<string>("");
  const [budgetError, setBudgetError] = useState<string | null>(null);
  const [budgetSaved, setBudgetSaved] = useState<string | null>(null);

  const runs = runsQuery.data?.results ?? [];
  const activeRunId = selectedRunId ?? runs[0]?.id ?? "";
  const runQuery = useAgentRun(slug, activeRunId);

  if (!slug) {
    return (
      <ErrorState
        title="Engagement not specified"
        message="Choose an engagement before viewing agent runs."
      />
    );
  }

  async function handleBudgetSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBudgetError(null);
    setBudgetSaved(null);
    try {
      await updateBudget.mutateAsync({
        token_budget: tokenBudget.trim() === "" ? null : Number(tokenBudget),
        cost_budget_usd: costBudget.trim() === "" ? null : costBudget.trim(),
        alert_threshold_percent: Number(threshold),
        hard_stop: hardStop,
        rationale: budgetRationale,
      });
      setBudgetRationale("");
      setBudgetSaved("Budget saved.");
    } catch (error) {
      setBudgetError(getErrorMessage(error));
    }
  }

  async function handleCancel() {
    if (!activeRunId) return;
    setActionError(null);
    try {
      await cancelRun.mutateAsync({ runId: activeRunId, rationale });
      setRationale("");
    } catch (error) {
      setActionError(getErrorMessage(error));
    }
  }

  async function handleRequeue() {
    if (!activeRunId) return;
    setActionError(null);
    try {
      await requeueRun.mutateAsync({ runId: activeRunId, rationale });
      setRationale("");
    } catch (error) {
      setActionError(getErrorMessage(error));
    }
  }

  const budget = budgetQuery.data;
  const observability = observabilityQuery.data;
  const selectedRun = runQuery.data;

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
        title="Agent runs & observability"
        description="Live run output, token and cost accounting, latency and rate-limit metrics, and operator cancel/requeue controls."
      />

      {observabilityQuery.isLoading && (
        <LoadingState label="Loading observability summary…" />
      )}
      {observabilityQuery.isError && (
        <ErrorState
          title="Could not load observability summary"
          message={getErrorMessage(observabilityQuery.error)}
          onRetry={() => void observabilityQuery.refetch()}
        />
      )}
      {observability && (
        <div className="mb-6 grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
          <Card title="Runs">
            <p className="text-2xl font-semibold text-slate-900">
              {observability.total_runs}
            </p>
            <p className="mt-1 text-xs text-slate-600">
              {Object.entries(observability.run_counts)
                .filter(([, count]) => count > 0)
                .map(([status, count]) => `${status}: ${count}`)
                .join(" · ") || "No runs recorded"}
            </p>
          </Card>
          <Card title="Token usage">
            <p className="text-2xl font-semibold text-slate-900">
              {observability.usage.total_tokens}
            </p>
            <p className="mt-1 text-xs text-slate-600">
              prompt {observability.usage.prompt_tokens} · completion{" "}
              {observability.usage.completion_tokens}
            </p>
          </Card>
          <Card title="Estimated cost">
            <p className="text-2xl font-semibold text-slate-900">
              ${observability.usage.estimated_cost_usd}
            </p>
            <p className="mt-1 text-xs text-slate-600">
              {observability.pricing_configured
                ? "Configured pricing"
                : "Default / unpriced model rates"}
            </p>
          </Card>
          <Card title="Provider & tool metrics">
            <p className="text-2xl font-semibold text-slate-900">
              {observability.latency_ms.average !== null
                ? `${observability.latency_ms.average} ms`
                : "—"}
            </p>
            <p className="mt-1 text-xs text-slate-600">
              calls {observability.metrics.provider_calls} · retries{" "}
              {observability.metrics.provider_retries} · rate limits{" "}
              {observability.metrics.rate_limits} · tools{" "}
              {observability.metrics.tool_calls} (failures{" "}
              {observability.metrics.tool_failures})
            </p>
          </Card>
        </div>
      )}

      {observability && observability.per_agent.length > 0 && (
        <Card title="Per-agent breakdown" className="mb-6">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="text-xs uppercase tracking-wide text-slate-500">
                <tr>
                  <th className="py-2 pr-4">Agent</th>
                  <th className="py-2 pr-4">Runs</th>
                  <th className="py-2 pr-4">Tokens</th>
                  <th className="py-2 pr-4">Cost</th>
                  <th className="py-2 pr-4">Provider calls</th>
                  <th className="py-2 pr-4">Rate limits</th>
                </tr>
              </thead>
              <tbody>
                {observability.per_agent.map((agent) => (
                  <tr key={agent.agent_id} className="border-t border-slate-100">
                    <td className="py-2 pr-4 font-medium text-slate-900">
                      {agent.agent_id}{" "}
                      <span className="text-xs text-slate-500">
                        ({agent.agent_role})
                      </span>
                    </td>
                    <td className="py-2 pr-4">{agent.run_count}</td>
                    <td className="py-2 pr-4">{agent.total_tokens}</td>
                    <td className="py-2 pr-4">${agent.estimated_cost_usd}</td>
                    <td className="py-2 pr-4">{agent.provider_calls}</td>
                    <td className="py-2 pr-4">{agent.rate_limits}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      )}

      <div className="mb-6 grid gap-6 lg:grid-cols-2">
        <Card
          title="Token & cost budget"
          description="Alerts and optional hard stop are evaluated deterministically from persisted run usage."
        >
          {budgetQuery.isLoading && <LoadingState label="Loading budget…" />}
          {budgetQuery.isError && (
            <ErrorState
              title="Could not load budget"
              message={getErrorMessage(budgetQuery.error)}
              onRetry={() => void budgetQuery.refetch()}
            />
          )}
          {budget && (
            <>
              <p className="mb-3 text-sm text-slate-700">
                {budget.configured ? (
                  <>
                    Token budget: {budget.token_budget ?? "unset"} (
                    {budget.usage.total_tokens} used
                    {budget.token_percent !== null
                      ? `, ${budget.token_percent}%`
                      : ""}
                    ) · Cost budget: {budget.cost_budget_usd ?? "unset"} ($
                    {budget.usage.estimated_cost_usd} used
                    {budget.cost_percent !== null
                      ? `, ${budget.cost_percent}%`
                      : ""}
                    ) · Threshold {budget.alert_threshold_percent}% · Hard stop{" "}
                    {budget.hard_stop ? "on" : "off"}
                    {budget.blocked ? " · BLOCKED" : ""}
                  </>
                ) : (
                  "No budget configured yet."
                )}
              </p>
              {budget.alerts.length > 0 && (
                <ul
                  aria-label="Budget alerts"
                  className="mb-3 space-y-2 text-sm"
                >
                  {budget.alerts.map((alert) => (
                    <li
                      key={alert.id}
                      className="rounded-md border border-amber-200 bg-amber-50 p-2 text-amber-900"
                    >
                      <span className="font-medium">{alert.kind}</span>:{" "}
                      {alert.message}
                    </li>
                  ))}
                </ul>
              )}
            </>
          )}
          {budgetError && (
            <div className="mb-3">
              <InlineAlert message={budgetError} />
            </div>
          )}
          {budgetSaved && (
            <p role="status" className="mb-3 text-sm text-emerald-700">
              {budgetSaved}
            </p>
          )}
          <form
            className="space-y-3"
            onSubmit={(event) => void handleBudgetSubmit(event)}
          >
            <div className="grid gap-3 sm:grid-cols-2">
              <div>
                <label
                  htmlFor="budget-token"
                  className="mb-1 block text-sm font-medium text-slate-700"
                >
                  Token budget
                </label>
                <input
                  id="budget-token"
                  type="number"
                  min={0}
                  value={tokenBudget}
                  onChange={(event) => setTokenBudget(event.target.value)}
                  className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
                />
              </div>
              <div>
                <label
                  htmlFor="budget-cost"
                  className="mb-1 block text-sm font-medium text-slate-700"
                >
                  Cost budget (USD)
                </label>
                <input
                  id="budget-cost"
                  inputMode="decimal"
                  value={costBudget}
                  onChange={(event) => setCostBudget(event.target.value)}
                  className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
                />
              </div>
              <div>
                <label
                  htmlFor="budget-threshold"
                  className="mb-1 block text-sm font-medium text-slate-700"
                >
                  Alert threshold (%)
                </label>
                <input
                  id="budget-threshold"
                  type="number"
                  min={1}
                  max={100}
                  value={threshold}
                  onChange={(event) => setThreshold(event.target.value)}
                  className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
                />
              </div>
              <label className="flex items-center gap-2 pt-6 text-sm text-slate-700">
                <input
                  type="checkbox"
                  checked={hardStop}
                  onChange={(event) => setHardStop(event.target.checked)}
                />
                Hard stop provider calls when exceeded
              </label>
            </div>
            <div>
              <label
                htmlFor="budget-rationale"
                className="mb-1 block text-sm font-medium text-slate-700"
              >
                Budget rationale
              </label>
              <input
                id="budget-rationale"
                value={budgetRationale}
                onChange={(event) => setBudgetRationale(event.target.value)}
                className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
              />
            </div>
            <Button type="submit" disabled={updateBudget.isPending}>
              Save budget
            </Button>
          </form>
        </Card>

        <Card
          title="Selected run"
          description="Live streamed model output, accumulated usage, and the durable event/tool timeline."
        >
          {runsQuery.isLoading && <LoadingState label="Loading agent runs…" />}
          {runsQuery.isError && (
            <ErrorState
              title="Could not load agent runs"
              message={getErrorMessage(runsQuery.error)}
              onRetry={() => void runsQuery.refetch()}
            />
          )}
          {!runsQuery.isLoading && runs.length === 0 && (
            <EmptyState
              title="No agent runs yet"
              description="Runs appear here once a worker claims a queued task."
            />
          )}
          {activeRunId && runQuery.isLoading && (
            <LoadingState label="Loading run details…" />
          )}
          {activeRunId && runQuery.isError && (
            <ErrorState
              title="Could not load run details"
              message={getErrorMessage(runQuery.error)}
              onRetry={() => void runQuery.refetch()}
            />
          )}
          {selectedRun && (
            <div className="space-y-4">
              <div className="flex flex-wrap items-center gap-2 text-sm">
                <span className="font-medium text-slate-900">
                  {selectedRun.agent_id || selectedRun.agent_role}
                </span>
                <StatusBadge value={selectedRun.status} />
                <span className="text-xs text-slate-500">
                  {selectedRun.provider}/{selectedRun.model} · attempt{" "}
                  {selectedRun.attempt_number}
                </span>
              </div>
              <p className="text-xs text-slate-600">
                Tokens: {selectedRun.prompt_tokens} prompt +{" "}
                {selectedRun.completion_tokens} completion ={" "}
                {selectedRun.total_tokens} · estimated cost $
                {selectedRun.estimated_cost_usd}
                {selectedRun.latency_ms !== null
                  ? ` · latency ${selectedRun.latency_ms} ms`
                  : ""}
              </p>
              {selectedRun.error_message && (
                <InlineAlert message={selectedRun.error_message} />
              )}
              <div>
                <h3 className="mb-1 text-xs font-semibold uppercase tracking-wide text-slate-500">
                  Live / streamed output
                </h3>
                <pre
                  aria-label="Run streamed output"
                  className="max-h-48 overflow-auto whitespace-pre-wrap rounded-md bg-slate-900 p-3 text-xs text-slate-100"
                >
                  {selectedRun.stream_text || "(no streamed output yet)"}
                </pre>
              </div>
              <div>
                <h3 className="mb-1 text-xs font-semibold uppercase tracking-wide text-slate-500">
                  Run timeline
                </h3>
                {(selectedRun.timeline ?? []).length === 0 ? (
                  <p className="text-sm text-slate-600">No timeline entries yet.</p>
                ) : (
                  <ol
                    aria-label="Run timeline"
                    className="max-h-48 space-y-1 overflow-auto text-xs text-slate-700"
                  >
                    {(selectedRun.timeline ?? []).map((entry) => (
                      <li key={`${entry.kind}-${entry.id}`}>
                        <span className="font-mono text-slate-500">
                          {formatDateTime(entry.timestamp)}
                        </span>{" "}
                        <span className="font-medium">{entry.event_type}</span>{" "}
                        — {entry.summary}
                      </li>
                    ))}
                  </ol>
                )}
              </div>
              <div>
                <h3 className="mb-1 text-xs font-semibold uppercase tracking-wide text-slate-500">
                  Knowledge influencing this run
                </h3>
                {(selectedRun.knowledge_used ?? []).length === 0 ? (
                  <p className="text-sm text-slate-600">
                    No published knowledge entries were loaded for this run.
                  </p>
                ) : (
                  <ul
                    aria-label="Knowledge used by run"
                    className="space-y-1 text-xs text-slate-700"
                  >
                    {(selectedRun.knowledge_used ?? []).map((entry) => (
                      <li key={entry.id}>
                        <span className="font-medium">
                          {entry.title || entry.id}
                        </span>{" "}
                        v{entry.version}
                        {entry.category ? ` · ${entry.category}` : ""} ·{" "}
                        <span className="break-all font-mono text-slate-500">
                          {entry.path || "—"}
                        </span>{" "}
                        @ {(entry.commit_hash || "—").slice(0, 12)}
                      </li>
                    ))}
                  </ul>
                )}
              </div>
              {actionError && <InlineAlert message={actionError} />}
              <div className="space-y-2 rounded-md bg-slate-50 p-3">
                <label
                  htmlFor="run-rationale"
                  className="block text-xs font-medium text-slate-700"
                >
                  Operator rationale
                </label>
                <input
                  id="run-rationale"
                  value={rationale}
                  onChange={(event) => setRationale(event.target.value)}
                  className="w-full rounded-md border border-slate-300 px-2 py-1.5 text-sm"
                />
                <div className="flex flex-wrap gap-2">
                  <Button
                    variant="danger"
                    disabled={!selectedRun.can_cancel || cancelRun.isPending}
                    onClick={() => void handleCancel()}
                  >
                    Cancel run
                  </Button>
                  <Button
                    variant="secondary"
                    disabled={!selectedRun.can_requeue || requeueRun.isPending}
                    onClick={() => void handleRequeue()}
                  >
                    Requeue run
                  </Button>
                </div>
              </div>
            </div>
          )}
        </Card>
      </div>

      <Card title="Agent runs">
        {runs.length === 0 ? (
          <EmptyState
            title="No runs to display"
            description="Run observability will populate as tasks are executed."
          />
        ) : (
          <ul className="divide-y divide-slate-100">
            {runs.map((run) => (
              <li
                key={run.id}
                className={`flex flex-wrap items-start justify-between gap-3 py-3 ${
                  run.id === activeRunId ? "bg-sky-50/60" : ""
                }`}
              >
                <div className="min-w-0">
                  <button
                    type="button"
                    className="text-left"
                    onClick={() => setSelectedRunId(run.id)}
                  >
                    <span className="block text-sm font-medium text-sky-800 hover:underline">
                      {run.task_title ?? run.agent_id ?? run.id}
                    </span>
                    <span className="text-xs text-slate-500">
                      {run.agent_id} · {run.provider}/{run.model} ·{" "}
                      {formatDateTime(run.created_at)}
                    </span>
                  </button>
                  {run.error_message && (
                    <p className="mt-1 max-w-xl break-words text-xs text-red-700">
                      {run.error_message}
                    </p>
                  )}
                </div>
                <div className="flex flex-wrap items-center gap-2 text-xs text-slate-600">
                  <StatusBadge value={run.status} />
                  <span>{run.total_tokens} tokens</span>
                  <span>${run.estimated_cost_usd}</span>
                </div>
              </li>
            ))}
          </ul>
        )}
      </Card>
    </>
  );
}
