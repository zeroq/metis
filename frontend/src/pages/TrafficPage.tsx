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
  useBindTrafficExchange,
  useEvidenceContent,
  useFindings,
  useTraffic,
  useTrafficExchange,
  useUnbindTrafficExchange,
} from "../hooks/useMetisQueries";
import { getErrorMessage } from "../lib/errors";
import { formatDateTime } from "../lib/format";
import type { TrafficBindingRole } from "../types/api";

const methods = ["", "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"];
const bindingRoles: TrafficBindingRole[] = ["PRIMARY", "SUPPORTING", "VALIDATION"];

export function TrafficPage() {
  const { slug = "" } = useParams<{ slug: string }>();
  const [search, setSearch] = useState("");
  const [method, setMethod] = useState("");
  const [statusCode, setStatusCode] = useState("");
  const [selectedId, setSelectedId] = useState("");
  const [findingId, setFindingId] = useState("");
  const [role, setRole] = useState<TrafficBindingRole>("SUPPORTING");
  const [note, setNote] = useState("");
  const [actionMessage, setActionMessage] = useState<string | null>(null);

  const trafficQuery = useTraffic(slug, {
    search: search.trim() || undefined,
    method: method || undefined,
    status_code: statusCode.trim() || undefined,
  });
  const exchanges = trafficQuery.data?.results ?? [];
  const activeId = exchanges.some((item) => item.id === selectedId)
    ? selectedId
    : exchanges[0]?.id || "";
  const detailQuery = useTrafficExchange(slug, activeId);
  const detail = detailQuery.data ?? exchanges.find((item) => item.id === activeId);
  const findingsQuery = useFindings(slug);
  const findings = findingsQuery.data?.results ?? [];
  const responseBodyQuery = useEvidenceContent(
    slug,
    detail?.response_evidence ?? "",
  );
  const bindMutation = useBindTrafficExchange(slug);
  const unbindMutation = useUnbindTrafficExchange(slug);

  if (!slug) {
    return (
      <ErrorState
        title="Engagement not specified"
        message="Choose an engagement before browsing traffic."
      />
    );
  }

  async function handleBind(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setActionMessage(null);
    if (!detail || !findingId) {
      setActionMessage("Select a captured exchange and finding first.");
      return;
    }
    try {
      await bindMutation.mutateAsync({
        exchangeId: detail.id,
        input: { finding_id: findingId, role, note: note.trim() },
      });
      setNote("");
      setActionMessage("Traffic exchange bound to finding.");
    } catch (error) {
      setActionMessage(getErrorMessage(error));
    }
  }

  async function handleUnbind(targetFindingId: string) {
    if (!detail) return;
    setActionMessage(null);
    try {
      await unbindMutation.mutateAsync({
        exchangeId: detail.id,
        findingId: targetFindingId,
      });
      setActionMessage("Traffic binding removed.");
    } catch (error) {
      setActionMessage(getErrorMessage(error));
    }
  }

  const responseBody = responseBodyQuery.data ?? "";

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
        title="HTTP traffic"
        description="Search recorded request/response exchanges, inspect sanitized headers and evidence-backed bodies, and bind exact proof to findings."
      />

      <div className="grid gap-6 lg:grid-cols-[minmax(0,1fr)_minmax(0,1.1fr)]">
        <Card
          title="Recorded exchanges"
          description="Only sanitized metadata is shown; raw bodies remain protected as evidence artifacts."
        >
          <div className="grid gap-3 sm:grid-cols-3">
            <div className="sm:col-span-3">
              <label
                htmlFor="traffic-search"
                className="mb-1 block text-sm font-medium text-slate-700"
              >
                Search URL or path
              </label>
              <input
                id="traffic-search"
                value={search}
                onChange={(event) => setSearch(event.target.value)}
                placeholder="/login or api.example.test"
                className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
              />
            </div>
            <div>
              <label
                htmlFor="traffic-method"
                className="mb-1 block text-sm font-medium text-slate-700"
              >
                Method
              </label>
              <select
                id="traffic-method"
                value={method}
                onChange={(event) => setMethod(event.target.value)}
                className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
              >
                {methods.map((value) => (
                  <option key={value || "ALL"} value={value}>
                    {value || "All methods"}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label
                htmlFor="traffic-status"
                className="mb-1 block text-sm font-medium text-slate-700"
              >
                Status code
              </label>
              <input
                id="traffic-status"
                value={statusCode}
                onChange={(event) => setStatusCode(event.target.value)}
                inputMode="numeric"
                placeholder="200"
                className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
              />
            </div>
          </div>

          <div className="mt-4">
            {trafficQuery.isLoading && (
              <LoadingState label="Loading recorded traffic…" />
            )}
            {trafficQuery.isError && (
              <ErrorState
                title="Traffic unavailable"
                message={getErrorMessage(trafficQuery.error)}
              />
            )}
            {!trafficQuery.isLoading &&
              !trafficQuery.isError &&
              exchanges.length === 0 && (
                <EmptyState
                  title="No matching exchanges"
                  description="Traffic appears here when recording proxy capture or explicit tool/import exchanges are recorded."
                />
              )}
            {exchanges.length > 0 && (
              <ul
                aria-label="Recorded exchanges"
                className="divide-y divide-slate-200 rounded-md border border-slate-200"
              >
                {exchanges.map((item) => (
                  <li key={item.id}>
                    <button
                      type="button"
                      onClick={() => {
                        setSelectedId(item.id);
                        setActionMessage(null);
                      }}
                      className={`block w-full px-3 py-2 text-left text-sm transition-colors ${
                        item.id === activeId
                          ? "bg-sky-50 text-sky-950"
                          : "hover:bg-slate-50"
                      }`}
                    >
                      <span className="mr-2 font-mono font-semibold">
                        {item.method}
                      </span>
                      <span className="break-all">{item.url}</span>
                      <span className="mt-1 flex flex-wrap items-center gap-2 text-xs text-slate-500">
                        <StatusBadge
                          value={
                            item.status_code ? String(item.status_code) : "No response"
                          }
                        />
                        <span>{item.source}</span>
                        <span>{formatDateTime(item.captured_at)}</span>
                        {item.bindings.length > 0 && (
                          <span>
                            {item.bindings.length} finding link
                            {item.bindings.length === 1 ? "" : "s"}
                          </span>
                        )}
                      </span>
                    </button>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </Card>

        <Card
          title="Exchange detail"
          description="Inspect sanitized request/response metadata and finding evidence bindings."
        >
          {!detail && (
            <EmptyState
              title="Select an exchange"
              description="Choose a recorded exchange to inspect its metadata and bindings."
            />
          )}
          {detail && (
            <div className="space-y-4">
              <div>
                <p className="font-mono text-sm font-semibold text-slate-900">
                  {detail.method} {detail.url}
                </p>
                <p className="mt-1 text-xs text-slate-500">
                  {detail.status_code ?? "No response"} {detail.reason_phrase} ·{" "}
                  {detail.source} · captured {formatDateTime(detail.captured_at)}
                  {detail.duration_ms != null ? ` · ${detail.duration_ms} ms` : ""}
                </p>
                <p className="mt-1 text-xs text-slate-500">
                  {detail.tool_id ? `Tool: ${detail.tool_id}` : "No tool source"}
                  {detail.tool_version ? ` v${detail.tool_version}` : ""} ·
                  request {detail.request_size} B · response {detail.response_size} B
                </p>
              </div>

              <dl className="grid gap-2 text-xs sm:grid-cols-2">
                <div>
                  <dt className="font-semibold text-slate-600">Task</dt>
                  <dd>
                    {detail.task_id ? (
                      <Link
                        className="text-sky-700 hover:underline"
                        to={`/engagements/${encodeURIComponent(slug)}/tasks/${detail.task_id}`}
                      >
                        {detail.task_id}
                      </Link>
                    ) : (
                      "Unlinked"
                    )}
                  </dd>
                </div>
                <div>
                  <dt className="font-semibold text-slate-600">Agent run / tool invocation</dt>
                  <dd className="space-x-2">
                    {detail.agent_run_id ? (
                      <Link
                        className="text-sky-700 hover:underline"
                        to={`/engagements/${encodeURIComponent(slug)}/agent-runs`}
                      >
                        {detail.agent_run_id}
                      </Link>
                    ) : (
                      <span>No agent run</span>
                    )}
                    <span>·</span>
                    {detail.tool_invocation ? (
                      <span className="font-mono">{detail.tool_invocation}</span>
                    ) : (
                      <span>No invocation</span>
                    )}
                  </dd>
                </div>
                <div>
                  <dt className="font-semibold text-slate-600">Target / endpoint</dt>
                  <dd className="space-x-2">
                    {detail.target ? (
                      <Link
                        className="text-sky-700 hover:underline"
                        to={`/engagements/${encodeURIComponent(slug)}/targets`}
                      >
                        {detail.target}
                      </Link>
                    ) : (
                      <span>Unlinked</span>
                    )}
                    <span>·</span>
                    {detail.endpoint ? (
                      <Link
                        className="text-sky-700 hover:underline"
                        to={`/engagements/${encodeURIComponent(slug)}/targets`}
                      >
                        {detail.endpoint}
                      </Link>
                    ) : (
                      <span>Unlinked</span>
                    )}
                  </dd>
                </div>
                <div>
                  <dt className="font-semibold text-slate-600">Request evidence</dt>
                  <dd>
                    {detail.request_evidence ? (
                      <Link
                        className="text-sky-700 hover:underline"
                        to={`/engagements/${encodeURIComponent(slug)}/evidence`}
                      >
                        {detail.request_evidence}
                      </Link>
                    ) : (
                      "None"
                    )}
                    {detail.request_evidence_purged ? " (purged)" : ""}
                  </dd>
                </div>
                <div>
                  <dt className="font-semibold text-slate-600">Response evidence</dt>
                  <dd>
                    {detail.response_evidence ? (
                      <Link
                        className="text-sky-700 hover:underline"
                        to={`/engagements/${encodeURIComponent(slug)}/evidence`}
                      >
                        {detail.response_evidence}
                      </Link>
                    ) : (
                      "None"
                    )}
                    {detail.response_evidence_purged ? " (purged)" : ""}
                  </dd>
                </div>
              </dl>

              {detail.response_incomplete && (
                <InlineAlert
                  message={`Capture incomplete (${detail.response_incomplete_reason || "incomplete response"}) — partial response is not complete evidence. Received ${detail.response_bytes_received ?? "unknown"} bytes${
                    detail.response_expected_length != null
                      ? ` of expected ${detail.response_expected_length}`
                      : ""
                  }${detail.response_read_error ? `; ${detail.response_read_error}` : ""}`}
                />
              )}

              {detail.capture_error && (
                <InlineAlert message={`Capture warning: ${detail.capture_error}`} />
              )}

              <div className="grid gap-3 sm:grid-cols-2">
                <div>
                  <h3 className="mb-1 text-sm font-semibold text-slate-800">
                    Request headers
                  </h3>
                  <pre className="max-h-48 overflow-auto rounded-md bg-slate-950 p-3 text-xs text-slate-100">
                    {JSON.stringify(detail.request_headers, null, 2)}
                  </pre>
                </div>
                <div>
                  <h3 className="mb-1 text-sm font-semibold text-slate-800">
                    Response headers
                  </h3>
                  <pre className="max-h-48 overflow-auto rounded-md bg-slate-950 p-3 text-xs text-slate-100">
                    {JSON.stringify(detail.response_headers, null, 2)}
                  </pre>
                </div>
              </div>

              {detail.response_evidence && !detail.response_evidence_purged && (
                <div>
                  <h3 className="mb-1 text-sm font-semibold text-slate-800">
                    Response preview (policy-safe)
                  </h3>
                  {responseBodyQuery.isLoading ? (
                    <LoadingState label="Loading redacted response preview…" />
                  ) : responseBodyQuery.isError ? (
                    <InlineAlert
                      message={getErrorMessage(responseBodyQuery.error)}
                    />
                  ) : (
                    <pre className="max-h-56 overflow-auto whitespace-pre-wrap rounded-md border border-slate-200 bg-slate-50 p-3 text-xs text-slate-800">
                      {responseBody.slice(0, 4000) || "(empty response body)"}
                    </pre>
                  )}
                </div>
              )}

              <div className="border-t border-slate-200 pt-4">
                <h3 className="mb-2 text-sm font-semibold text-slate-800">
                  Finding evidence bindings
                </h3>
                {detail.bindings.length === 0 ? (
                  <p className="text-sm text-slate-500">
                    No findings are bound to this exchange.
                  </p>
                ) : (
                  <ul className="space-y-2">
                    {detail.bindings.map((binding) => (
                      <li
                        key={binding.id}
                        className="rounded-md border border-slate-200 p-2 text-sm"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div>
                            <Link
                              className="font-semibold text-sky-700 hover:underline"
                              to={`/engagements/${encodeURIComponent(slug)}/findings`}
                            >
                              {binding.finding_title}
                            </Link>
                            <span className="ml-2 text-xs text-slate-500">
                              {binding.role} · {binding.bound_by_name || "system"}
                            </span>
                            {binding.note && (
                              <p className="mt-1 text-xs text-slate-600">
                                {binding.note}
                              </p>
                            )}
                          </div>
                          <Button
                            type="button"
                            variant="secondary"
                            onClick={() => void handleUnbind(binding.finding)}
                            disabled={unbindMutation.isPending}
                          >
                            Unbind from {binding.finding_title}
                          </Button>
                        </div>
                      </li>
                    ))}
                  </ul>
                )}

                <form
                  className="mt-4 space-y-3 rounded-md border border-slate-200 bg-slate-50 p-3"
                  onSubmit={(event) => void handleBind(event)}
                >
                  <div className="grid gap-3 sm:grid-cols-2">
                    <div>
                      <label
                        htmlFor="traffic-binding-finding"
                        className="mb-1 block text-sm font-medium text-slate-700"
                      >
                        Finding
                      </label>
                      <select
                        id="traffic-binding-finding"
                        value={findingId}
                        onChange={(event) => setFindingId(event.target.value)}
                        className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
                      >
                        <option value="">Select finding</option>
                        {findings.map((finding) => (
                          <option key={finding.id} value={finding.id}>
                            {finding.title} ({finding.status})
                          </option>
                        ))}
                      </select>
                    </div>
                    <div>
                      <label
                        htmlFor="traffic-binding-role"
                        className="mb-1 block text-sm font-medium text-slate-700"
                      >
                        Binding role
                      </label>
                      <select
                        id="traffic-binding-role"
                        value={role}
                        onChange={(event) =>
                          setRole(event.target.value as TrafficBindingRole)
                        }
                        className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
                      >
                        {bindingRoles.map((value) => (
                          <option key={value} value={value}>
                            {value}
                          </option>
                        ))}
                      </select>
                    </div>
                  </div>
                  <div>
                    <label
                      htmlFor="traffic-binding-note"
                      className="mb-1 block text-sm font-medium text-slate-700"
                    >
                      Binding note
                    </label>
                    <input
                      id="traffic-binding-note"
                      value={note}
                      onChange={(event) => setNote(event.target.value)}
                      placeholder="Why this exchange proves the finding"
                      className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
                    />
                  </div>
                  <Button
                    type="submit"
                    disabled={bindMutation.isPending || !findingId}
                  >
                    Bind exchange to finding
                  </Button>
                </form>
                {actionMessage && (
                  <p role="status" className="mt-2 text-sm text-slate-700">
                    {actionMessage}
                  </p>
                )}
              </div>
            </div>
          )}
        </Card>
      </div>
    </>
  );
}
