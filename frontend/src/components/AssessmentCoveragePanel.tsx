import { Link } from "react-router-dom";

import { useAssessmentCoverage } from "../hooks/useMetisQueries";
import { getErrorMessage } from "../lib/errors";
import { formatDateTime } from "../lib/format";
import type { CoverageCategory } from "../types/api";
import { Card } from "./ui/Card";
import { ErrorState, LoadingState } from "./ui/StatePanels";
import { StatusBadge } from "./ui/StatusBadge";

interface AssessmentCoveragePanelProps {
  slug: string;
}

const categoryLabels: Record<string, string> = {
  recon: "Recon",
  web: "Web testing",
  api: "API testing",
  validation: "Validation",
  poc: "PoC / reproduction",
};

function categoryTone(category: CoverageCategory) {
  if (category.status === "COMPLETED" || category.status === "NOT_APPLICABLE") {
    return "success";
  }
  if (category.status === "BLOCKED") {
    return "danger";
  }
  return "warning";
}

export function AssessmentCoveragePanel({ slug }: AssessmentCoveragePanelProps) {
  const query = useAssessmentCoverage(slug);

  return (
    <Card
      title="Assessment coverage & completion"
      description="Deterministic view of approved scope, discovered attack surface, required test categories, findings, PoCs, and blocking gates. The orchestrator only completes the engagement when these criteria are satisfied."
      actions={
        query.data && (
          <StatusBadge
            value={
              query.data.completion.is_complete
                ? "COMPLETED"
                : query.data.completion.can_complete
                  ? "READY TO COMPLETE"
                  : "INCOMPLETE"
            }
            tone={
              query.data.completion.is_complete
                ? "info"
                : query.data.completion.can_complete
                  ? "success"
                  : "warning"
            }
          />
        )
      }
    >
      {query.isLoading && <LoadingState label="Loading assessment coverage…" />}
      {query.isError && (
        <ErrorState
          title="Could not load assessment coverage"
          message={getErrorMessage(query.error)}
          onRetry={() => void query.refetch()}
        />
      )}
      {query.data && (
        <div className="space-y-5 text-sm">
          <dl className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
            <div className="rounded-md border border-slate-200 p-3">
              <dt className="text-xs uppercase tracking-wide text-slate-500">
                Approved scope units
              </dt>
              <dd className="mt-1 text-lg font-semibold text-slate-900">
                {query.data.scope.approved_units}
              </dd>
              <dd className="text-xs text-slate-600">
                Status {query.data.scope.status}
              </dd>
            </div>
            <div className="rounded-md border border-slate-200 p-3">
              <dt className="text-xs uppercase tracking-wide text-slate-500">
                Discovered targets
              </dt>
              <dd className="mt-1 text-lg font-semibold text-slate-900">
                {query.data.targets.processed} / {query.data.targets.total}
              </dd>
              <dd className="text-xs text-slate-600">processed</dd>
            </div>
            <div className="rounded-md border border-slate-200 p-3">
              <dt className="text-xs uppercase tracking-wide text-slate-500">
                Endpoint coverage
              </dt>
              <dd className="mt-1 text-lg font-semibold text-slate-900">
                {query.data.endpoints.covered + query.data.endpoints.skipped} /{" "}
                {query.data.endpoints.total}
              </dd>
              <dd className="text-xs text-slate-600">
                covered or explicitly skipped
              </dd>
            </div>
            <div className="rounded-md border border-slate-200 p-3">
              <dt className="text-xs uppercase tracking-wide text-slate-500">
                Confirmed findings
              </dt>
              <dd className="mt-1 text-lg font-semibold text-slate-900">
                {query.data.findings.confirmed.length}
              </dd>
              <dd className="text-xs text-slate-600">
                {query.data.pocs.settled} PoC(s) settled
              </dd>
            </div>
          </dl>

          <section aria-label="Required test categories">
            <h3 className="mb-2 text-xs font-semibold uppercase tracking-wide text-slate-500">
              Required test categories
            </h3>
            <ul className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
              {Object.entries(query.data.categories).map(([name, category]) => (
                <li
                  key={name}
                  className="rounded-md border border-slate-200 p-3"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-medium text-slate-900">
                      {categoryLabels[name] ?? name}
                    </span>
                    <StatusBadge
                      value={category.status}
                      tone={categoryTone(category)}
                    />
                  </div>
                  <p className="mt-1 text-xs text-slate-500">
                    {category.required ? "Required" : "Optional"} ·{" "}
                    {category.applicable ? "applicable" : "not applicable"}
                  </p>
                  {category.reasons.length > 0 && (
                    <ul className="mt-2 list-disc space-y-1 pl-4 text-xs text-slate-600">
                      {category.reasons.slice(0, 3).map((reason) => (
                        <li key={reason}>{reason}</li>
                      ))}
                    </ul>
                  )}
                </li>
              ))}
            </ul>
          </section>

          <section aria-label="Completion blockers">
            <h3 className="mb-2 text-xs font-semibold uppercase tracking-wide text-slate-500">
              {query.data.completion.blocking_reasons.length > 0
                ? "Remaining before completion"
                : "Completion criteria satisfied"}
            </h3>
            {query.data.completion.blocking_reasons.length > 0 ? (
              <ul className="list-disc space-y-1 rounded-md border border-amber-200 bg-amber-50 p-3 pl-7 text-amber-900">
                {query.data.completion.blocking_reasons.slice(0, 12).map(
                  (reason, index) => (
                    <li key={`${index}-${reason}`}>{reason}</li>
                  ),
                )}
              </ul>
            ) : (
              <p className="rounded-md border border-emerald-200 bg-emerald-50 p-3 text-emerald-900">
                {query.data.completion.is_complete
                  ? "All completion criteria are satisfied and the engagement is complete."
                  : "All completion criteria are satisfied; the orchestrator will mark the engagement COMPLETED on its next sweep."}
              </p>
            )}
          </section>

          {query.data.unresolved_evidence_questions.length > 0 && (
            <section aria-label="Unresolved evidence and questions">
              <h3 className="mb-2 text-xs font-semibold uppercase tracking-wide text-slate-500">
                Unresolved evidence & questions
              </h3>
              <ul className="list-disc space-y-1 pl-5 text-slate-700">
                {query.data.unresolved_evidence_questions
                  .slice(0, 10)
                  .map((item) => (
                    <li key={`${item.kind}-${item.id}`}>{item.summary}</li>
                  ))}
              </ul>
            </section>
          )}

          {query.data.pending_attention.gates.length > 0 && (
            <section aria-label="Pending human gates">
              <h3 className="mb-2 text-xs font-semibold uppercase tracking-wide text-slate-500">
                Pending human gates
              </h3>
              <ul className="space-y-2">
                {query.data.pending_attention.gates.map((gate) => (
                  <li
                    key={gate.id}
                    className="flex flex-wrap items-start justify-between gap-2 rounded-md border border-amber-200 p-3"
                  >
                    <div>
                      <StatusBadge value={gate.action_type} tone="warning" />
                      <p className="mt-1 text-slate-700">{gate.rationale}</p>
                    </div>
                    <Link
                      className="text-xs font-medium text-sky-700 underline-offset-2 hover:underline"
                      to={`/engagements/${slug}/approvals`}
                    >
                      Review gate
                    </Link>
                  </li>
                ))}
              </ul>
            </section>
          )}

          {query.data.endpoints.unresolved.length > 0 && (
            <section aria-label="Unresolved endpoints">
              <h3 className="mb-2 text-xs font-semibold uppercase tracking-wide text-slate-500">
                Unresolved endpoints
              </h3>
              <ul className="space-y-2">
                {query.data.endpoints.unresolved.slice(0, 10).map((endpoint) => (
                  <li
                    key={endpoint.id}
                    className="rounded-md border border-slate-200 p-3"
                  >
                    <div className="flex flex-wrap items-center gap-2">
                      <StatusBadge value={endpoint.status} />
                      <span className="text-xs font-medium uppercase text-slate-500">
                        {endpoint.endpoint_class} · auth:{" "}
                        {endpoint.auth_context}
                      </span>
                    </div>
                    <p className="mt-1 break-all font-mono text-xs text-slate-800">
                      {endpoint.method} {endpoint.url}
                    </p>
                    {endpoint.reasons.length > 0 && (
                      <p className="mt-1 text-xs text-slate-600">
                        {endpoint.reasons[0]}
                      </p>
                    )}
                  </li>
                ))}
              </ul>
            </section>
          )}

          <p className="text-xs text-slate-500">
            Last evaluated{" "}
            <time dateTime={query.data.evaluated_at}>
              {formatDateTime(query.data.evaluated_at)}
            </time>
          </p>
        </div>
      )}
    </Card>
  );
}
