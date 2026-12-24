import { Link } from "react-router-dom";

import { useReconExpansion } from "../hooks/useMetisQueries";
import { getErrorMessage } from "../lib/errors";
import { formatDateTime } from "../lib/format";
import type { ReconExpansionCandidate } from "../types/api";
import { Card } from "./ui/Card";
import {
  EmptyState,
  ErrorState,
  LoadingState,
} from "./ui/StatePanels";
import { StatusBadge } from "./ui/StatusBadge";

interface ReconExpansionPanelProps {
  slug: string;
}

const stateOrder = ["READY", "PENDING_APPROVAL", "EXPANDED", "REJECTED"];

function CandidateRow({
  slug,
  candidate,
}: {
  slug: string;
  candidate: ReconExpansionCandidate;
}) {
  return (
    <li className="rounded-md border border-slate-200 p-3">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <StatusBadge value={candidate.state} />
            <span className="text-xs font-medium uppercase text-slate-500">
              {candidate.kind}
            </span>
          </div>
          <p className="mt-2 break-all font-mono text-sm text-slate-900">
            {candidate.value}
          </p>
          {candidate.resolved_addresses.length > 0 && (
            <p className="mt-1 break-all text-xs text-slate-600">
              Resolved: {candidate.resolved_addresses.join(", ")}
            </p>
          )}
          {candidate.reason && (
            <p className="mt-1 text-sm text-slate-600">{candidate.reason}</p>
          )}
          <p className="mt-1 text-xs text-slate-500">
            Updated{" "}
            <time dateTime={candidate.updated_at}>
              {formatDateTime(candidate.updated_at)}
            </time>
          </p>
        </div>
        {candidate.approval_id && (
          <Link
            className="text-xs font-medium text-sky-700 underline-offset-2 hover:underline"
            to={`/engagements/${slug}/approvals`}
          >
            Review approval
          </Link>
        )}
      </div>
    </li>
  );
}

export function ReconExpansionPanel({ slug }: ReconExpansionPanelProps) {
  const query = useReconExpansion(slug);

  return (
    <Card
      title="Recon target expansion"
      description="Deduplicated recon candidates derived from approved scope. Large CIDR or wildcard expansions wait for an explicit human approval before probes are scheduled."
    >
      {query.isLoading && <LoadingState label="Loading recon expansion…" />}
      {query.isError && (
        <ErrorState
          title="Could not load recon expansion"
          message={getErrorMessage(query.error)}
          onRetry={() => void query.refetch()}
        />
      )}
      {query.data && query.data.total === 0 && (
        <EmptyState
          title="No recon candidates yet"
          description="Active engagements with approved scope rules are expanded into deduplicated recon candidates automatically."
        />
      )}
      {query.data && query.data.total > 0 && (
        <div className="space-y-4">
          <dl className="flex flex-wrap gap-2" aria-label="Recon expansion counts">
            {stateOrder.map((state) => (
              <div
                key={state}
                className="flex items-center gap-2 rounded-md border border-slate-200 px-2 py-1"
              >
                <dt>
                  <StatusBadge value={state} />
                </dt>
                <dd className="text-sm font-semibold text-slate-800">
                  {query.data.counts[state] ?? 0}
                </dd>
              </div>
            ))}
          </dl>
          <ul className="space-y-3" aria-label="Recon expansion candidates">
            {query.data.candidates.map((candidate) => (
              <CandidateRow
                key={candidate.id}
                slug={slug}
                candidate={candidate}
              />
            ))}
          </ul>
        </div>
      )}
    </Card>
  );
}
