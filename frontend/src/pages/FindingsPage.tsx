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
  useCreateFinding,
  useCreateFindingChallenge,
  useEndpoints,
  useFindings,
  useResolveFindingChallenge,
  useTargets,
  useTransitionFinding,
} from "../hooks/useMetisQueries";
import { getErrorMessage } from "../lib/errors";
import { formatDateTime } from "../lib/format";
import type {
  Finding,
  FindingConfidence,
  FindingSeverity,
  FindingStatus,
} from "../types/api";

const severities: FindingSeverity[] = ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"];
const confidences: FindingConfidence[] = ["LOW", "MEDIUM", "HIGH"];

const allowedTransitions: Record<FindingStatus, FindingStatus[]> = {
  NEW: ["TRIAGE", "NEEDS_EVIDENCE", "VALIDATING", "NEEDS_HUMAN_REVIEW"],
  TRIAGE: [
    "NEEDS_EVIDENCE",
    "VALIDATING",
    "FALSE_POSITIVE",
    "INCONCLUSIVE",
    "DUPLICATE",
    "NEEDS_HUMAN_REVIEW",
    "CLOSED",
  ],
  NEEDS_EVIDENCE: ["TRIAGE", "VALIDATING", "INCONCLUSIVE", "NEEDS_HUMAN_REVIEW"],
  VALIDATING: [
    "NEEDS_EVIDENCE",
    "CONFIRMED",
    "FALSE_POSITIVE",
    "INCONCLUSIVE",
    "DUPLICATE",
    "NEEDS_HUMAN_REVIEW",
  ],
  CONFIRMED: ["VALIDATING", "NEEDS_HUMAN_REVIEW", "ACCEPTED_RISK", "CLOSED"],
  FALSE_POSITIVE: ["TRIAGE", "NEEDS_HUMAN_REVIEW", "CLOSED"],
  INCONCLUSIVE: [
    "TRIAGE",
    "NEEDS_EVIDENCE",
    "VALIDATING",
    "NEEDS_HUMAN_REVIEW",
    "CLOSED",
  ],
  DUPLICATE: ["TRIAGE", "NEEDS_HUMAN_REVIEW", "CLOSED"],
  NEEDS_HUMAN_REVIEW: [
    "TRIAGE",
    "NEEDS_EVIDENCE",
    "VALIDATING",
    "CONFIRMED",
    "FALSE_POSITIVE",
    "INCONCLUSIVE",
    "DUPLICATE",
    "ACCEPTED_RISK",
    "CLOSED",
  ],
  ACCEPTED_RISK: ["NEEDS_HUMAN_REVIEW", "CLOSED"],
  CLOSED: ["TRIAGE"],
};

function FindingCard({
  slug,
  finding,
  allFindings,
}: {
  slug: string;
  finding: Finding;
  allFindings: Finding[];
}) {
  const transitionFinding = useTransitionFinding(slug);
  const createChallenge = useCreateFindingChallenge(slug);
  const resolveChallenge = useResolveFindingChallenge(slug);
  const options = allowedTransitions[finding.status];
  const [status, setStatus] = useState<FindingStatus>(
    options[0] ?? finding.status,
  );
  const [rationale, setRationale] = useState("");
  const [duplicateOfId, setDuplicateOfId] = useState("");
  const [challengeMessage, setChallengeMessage] = useState("");
  const [challengeKind, setChallengeKind] = useState("CHALLENGE");
  const [resolutions, setResolutions] = useState<Record<string, string>>({});
  const [error, setError] = useState<string | null>(null);

  async function handleTransition(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError(null);
    try {
      await transitionFinding.mutateAsync({
        findingId: finding.id,
        input: {
          status,
          rationale,
          duplicate_of_id:
            status === "DUPLICATE" && duplicateOfId
              ? duplicateOfId
              : undefined,
        },
      });
      setRationale("");
      setDuplicateOfId("");
    } catch (submitError) {
      setError(getErrorMessage(submitError));
    }
  }

  async function handleChallenge(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError(null);
    try {
      await createChallenge.mutateAsync({
        findingId: finding.id,
        input: { message: challengeMessage, kind: challengeKind },
      });
      setChallengeMessage("");
    } catch (submitError) {
      setError(getErrorMessage(submitError));
    }
  }

  async function handleResolve(challengeId: string) {
    setError(null);
    try {
      await resolveChallenge.mutateAsync({
        findingId: finding.id,
        challengeId,
        input: {
          resolution: resolutions[challengeId] ?? "",
          status: "RESOLVED",
        },
      });
      setResolutions((previous) => ({ ...previous, [challengeId]: "" }));
    } catch (submitError) {
      setError(getErrorMessage(submitError));
    }
  }

  return (
    <li className="rounded-md border border-slate-200 p-4">
      <div className="flex flex-wrap items-center gap-2">
        <h3 className="text-sm font-semibold text-slate-900">
          {finding.title}
        </h3>
        <StatusBadge value={finding.status} />
        <StatusBadge value={finding.severity} />
        <span className="text-xs text-slate-500">
          confidence {finding.confidence}
        </span>
      </div>
      {finding.description && (
        <p className="mt-2 text-sm text-slate-700">{finding.description}</p>
      )}
      <p className="mt-1 text-xs text-slate-500">
        Reported by {finding.reported_by} ·{" "}
        {formatDateTime(finding.created_at)}
        {finding.reviewed_by
          ? ` · reviewed by ${finding.reviewed_by} at ${formatDateTime(
              finding.reviewed_at ?? finding.updated_at,
            )}`
          : ""}
        {finding.duplicate_of_id
          ? ` · duplicate of ${finding.duplicate_of_id}`
          : ""}
      </p>
      <p className="mt-1 text-xs text-slate-500">
        Evidence: {finding.evidence_ids.length > 0 ? finding.evidence_ids.join(", ") : "none"}
        {finding.validation_rationale
          ? ` · validation: ${finding.validation_rationale}`
          : ""}
      </p>

      {error && (
        <div className="mt-3">
          <InlineAlert message={error} />
        </div>
      )}

      <form
        className="mt-3 space-y-2 rounded-md bg-slate-50 p-3"
        onSubmit={(event) => void handleTransition(event)}
      >
        <div className="grid gap-2 sm:grid-cols-2">
          <div>
            <label
              htmlFor={`finding-status-${finding.id}`}
              className="mb-1 block text-xs font-medium text-slate-700"
            >
              Next status
            </label>
            <select
              id={`finding-status-${finding.id}`}
              value={status}
              onChange={(event) =>
                setStatus(event.target.value as FindingStatus)
              }
              className="w-full rounded-md border border-slate-300 px-2 py-1.5 text-sm"
            >
              {options.map((value) => (
                <option key={value} value={value}>
                  {value}
                </option>
              ))}
            </select>
          </div>
          {status === "DUPLICATE" && (
            <div>
              <label
                htmlFor={`finding-duplicate-${finding.id}`}
                className="mb-1 block text-xs font-medium text-slate-700"
              >
                Canonical finding
              </label>
              <select
                id={`finding-duplicate-${finding.id}`}
                value={duplicateOfId}
                onChange={(event) => setDuplicateOfId(event.target.value)}
                className="w-full rounded-md border border-slate-300 px-2 py-1.5 text-sm"
              >
                <option value="">Select canonical finding</option>
                {allFindings
                  .filter((candidate) => candidate.id !== finding.id)
                  .map((candidate) => (
                    <option key={candidate.id} value={candidate.id}>
                      {candidate.title}
                    </option>
                  ))}
              </select>
            </div>
          )}
        </div>
        <div>
          <label
            htmlFor={`finding-rationale-${finding.id}`}
            className="mb-1 block text-xs font-medium text-slate-700"
          >
            Transition rationale
          </label>
          <input
            id={`finding-rationale-${finding.id}`}
            value={rationale}
            onChange={(event) => setRationale(event.target.value)}
            className="w-full rounded-md border border-slate-300 px-2 py-1.5 text-sm"
          />
        </div>
        <Button
          type="submit"
          variant="secondary"
          disabled={transitionFinding.isPending || options.length === 0}
        >
          Transition
        </Button>
      </form>

      <div className="mt-3">
        <h4 className="text-xs font-semibold uppercase tracking-wide text-slate-500">
          Challenges and validation history
        </h4>
        {finding.transitions.length > 0 && (
          <ol className="mt-2 space-y-1 text-xs text-slate-600">
            {finding.transitions.map((transition) => (
              <li key={transition.id}>
                {transition.from_status || "(new)"} → {transition.to_status} ·{" "}
                {transition.actor} · {formatDateTime(transition.created_at)}
                {transition.rationale ? ` — ${transition.rationale}` : ""}
              </li>
            ))}
          </ol>
        )}
        {finding.challenges.length > 0 && (
          <ul className="mt-2 space-y-2 text-xs text-slate-700">
            {finding.challenges.map((challenge) => (
              <li
                key={challenge.id}
                className="rounded border border-slate-200 bg-white p-2"
              >
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-semibold">{challenge.kind}</span>
                  <StatusBadge value={challenge.status} />
                  <span className="text-slate-500">
                    by {challenge.raised_by}
                  </span>
                </div>
                <p className="mt-1">{challenge.message}</p>
                {challenge.resolution && (
                  <p className="mt-1 text-slate-600">
                    Resolution: {challenge.resolution}
                  </p>
                )}
                {challenge.status === "OPEN" && (
                  <div className="mt-2 flex flex-wrap gap-2">
                    <input
                      aria-label={`Resolution for challenge ${challenge.id}`}
                      value={resolutions[challenge.id] ?? ""}
                      onChange={(event) =>
                        setResolutions((previous) => ({
                          ...previous,
                          [challenge.id]: event.target.value,
                        }))
                      }
                      placeholder="Resolution"
                      className="min-w-48 flex-1 rounded-md border border-slate-300 px-2 py-1 text-xs"
                    />
                    <Button
                      variant="secondary"
                      onClick={() => void handleResolve(challenge.id)}
                      disabled={resolveChallenge.isPending}
                    >
                      Resolve
                    </Button>
                  </div>
                )}
              </li>
            ))}
          </ul>
        )}
        <form
          className="mt-2 flex flex-wrap items-end gap-2"
          onSubmit={(event) => void handleChallenge(event)}
        >
          <div>
            <label
              htmlFor={`challenge-kind-${finding.id}`}
              className="mb-1 block text-xs font-medium text-slate-700"
            >
              Kind
            </label>
            <select
              id={`challenge-kind-${finding.id}`}
              value={challengeKind}
              onChange={(event) => setChallengeKind(event.target.value)}
              className="rounded-md border border-slate-300 px-2 py-1.5 text-xs"
            >
              <option value="CHALLENGE">CHALLENGE</option>
              <option value="EVIDENCE_REQUEST">EVIDENCE_REQUEST</option>
            </select>
          </div>
          <div className="min-w-48 flex-1">
            <label
              htmlFor={`challenge-message-${finding.id}`}
              className="mb-1 block text-xs font-medium text-slate-700"
            >
              Challenge or evidence request
            </label>
            <input
              id={`challenge-message-${finding.id}`}
              value={challengeMessage}
              onChange={(event) => setChallengeMessage(event.target.value)}
              required
              className="w-full rounded-md border border-slate-300 px-2 py-1.5 text-xs"
            />
          </div>
          <Button
            type="submit"
            variant="secondary"
            disabled={createChallenge.isPending}
          >
            Add challenge
          </Button>
        </form>
      </div>
    </li>
  );
}

export function FindingsPage() {
  const { slug = "" } = useParams<{ slug: string }>();
  const findingsQuery = useFindings(slug);
  const targetsQuery = useTargets(slug);
  const endpointsQuery = useEndpoints(slug);
  const createFinding = useCreateFinding(slug);

  const [title, setTitle] = useState("");
  const [description, setDescription] = useState("");
  const [severity, setSeverity] = useState<FindingSeverity>("MEDIUM");
  const [confidence, setConfidence] = useState<FindingConfidence>("MEDIUM");
  const [targetId, setTargetId] = useState("");
  const [endpointId, setEndpointId] = useState("");
  const [error, setError] = useState<string | null>(null);

  const findings = findingsQuery.data?.results ?? [];
  const targets = targetsQuery.data?.results ?? [];
  const endpoints = endpointsQuery.data?.results ?? [];

  async function handleCreate(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError(null);
    try {
      await createFinding.mutateAsync({
        title,
        description,
        severity,
        confidence,
        target_id: targetId || null,
        endpoint_id: endpointId || null,
      });
      setTitle("");
      setDescription("");
      setTargetId("");
      setEndpointId("");
    } catch (submitError) {
      setError(getErrorMessage(submitError));
    }
  }

  if (!slug) {
    return (
      <ErrorState
        title="Engagement not specified"
        message="Choose an engagement before viewing findings."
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
        title="Findings"
        description="Candidate findings stay distinct from confirmed findings; validation, challenges, duplicates, and every transition are preserved."
      />

      <Card
        title="Report candidate finding"
        description="Severity and confidence are recorded separately."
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
          <div>
            <label
              htmlFor="finding-title"
              className="mb-1 block text-sm font-medium text-slate-700"
            >
              Title
            </label>
            <input
              id="finding-title"
              value={title}
              onChange={(event) => setTitle(event.target.value)}
              required
              className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
            />
          </div>
          <div>
            <label
              htmlFor="finding-description"
              className="mb-1 block text-sm font-medium text-slate-700"
            >
              Description
            </label>
            <textarea
              id="finding-description"
              value={description}
              onChange={(event) => setDescription(event.target.value)}
              rows={2}
              className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
            />
          </div>
          <div className="grid gap-3 sm:grid-cols-4">
            <div>
              <label
                htmlFor="finding-severity"
                className="mb-1 block text-sm font-medium text-slate-700"
              >
                Severity
              </label>
              <select
                id="finding-severity"
                value={severity}
                onChange={(event) =>
                  setSeverity(event.target.value as FindingSeverity)
                }
                className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
              >
                {severities.map((value) => (
                  <option key={value} value={value}>
                    {value}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label
                htmlFor="finding-confidence"
                className="mb-1 block text-sm font-medium text-slate-700"
              >
                Confidence
              </label>
              <select
                id="finding-confidence"
                value={confidence}
                onChange={(event) =>
                  setConfidence(event.target.value as FindingConfidence)
                }
                className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
              >
                {confidences.map((value) => (
                  <option key={value} value={value}>
                    {value}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label
                htmlFor="finding-target"
                className="mb-1 block text-sm font-medium text-slate-700"
              >
                Target
              </label>
              <select
                id="finding-target"
                value={targetId}
                onChange={(event) => setTargetId(event.target.value)}
                className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
              >
                <option value="">Unlinked</option>
                {targets.map((target) => (
                  <option key={target.id} value={target.id}>
                    {target.kind}:{target.identifier}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label
                htmlFor="finding-endpoint"
                className="mb-1 block text-sm font-medium text-slate-700"
              >
                Endpoint
              </label>
              <select
                id="finding-endpoint"
                value={endpointId}
                onChange={(event) => setEndpointId(event.target.value)}
                className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
              >
                <option value="">Unlinked</option>
                {endpoints
                  .filter(
                    (endpoint) => !targetId || endpoint.target_id === targetId,
                  )
                  .map((endpoint) => (
                    <option key={endpoint.id} value={endpoint.id}>
                      {endpoint.method} {endpoint.url}
                    </option>
                  ))}
              </select>
            </div>
          </div>
          <Button type="submit" disabled={createFinding.isPending}>
            {createFinding.isPending ? "Saving…" : "Create finding"}
          </Button>
        </form>
      </Card>

      <div className="mt-6">
        <Card title="Finding lifecycle">
          {findingsQuery.isLoading && (
            <LoadingState label="Loading findings…" />
          )}
          {findingsQuery.isError && (
            <ErrorState
              title="Could not load findings"
              message={getErrorMessage(findingsQuery.error)}
              onRetry={() => void findingsQuery.refetch()}
            />
          )}
          {findingsQuery.data && findings.length === 0 && (
            <EmptyState
              title="No findings reported yet"
              description="Reported observations become candidate findings until validated."
            />
          )}
          {findings.length > 0 && (
            <ul className="space-y-4" aria-label="Findings">
              {findings.map((finding) => (
                <FindingCard
                  key={finding.id}
                  slug={slug}
                  finding={finding}
                  allFindings={findings}
                />
              ))}
            </ul>
          )}
        </Card>
      </div>
    </>
  );
}
