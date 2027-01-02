import { useState } from "react";
import { Link, useParams } from "react-router-dom";

import { EvidenceContentDialog } from "../components/EvidenceContentDialog";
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
  useCreateEvidence,
  useEvidence,
  usePlaceEvidenceLegalHold,
  usePurgeEvidence,
  useRedactEvidence,
  useReviewEvidence,
  useTargets,
  useVerifyEvidence,
} from "../hooks/useMetisQueries";
import { getErrorMessage } from "../lib/errors";
import { formatDateTime } from "../lib/format";
import { metisApi } from "../services/metisApi";
import type {
  ArtifactType,
  Classification,
  EvidenceArtifact,
} from "../types/api";

const artifactTypes: ArtifactType[] = [
  "TOOL_OUTPUT",
  "HTTP_REQUEST",
  "HTTP_RESPONSE",
  "SCREENSHOT",
  "LOG",
  "POC",
  "OTHER",
];
const classifications: Classification[] = [
  "PUBLIC",
  "INTERNAL",
  "SENSITIVE",
  "RESTRICTED",
];

export function EvidencePage() {
  const { slug = "" } = useParams<{ slug: string }>();
  const targetsQuery = useTargets(slug);
  const [filterTarget, setFilterTarget] = useState("");
  const [filterClassification, setFilterClassification] = useState("");
  const [filterNeedsReview, setFilterNeedsReview] = useState(false);
  const evidenceQuery = useEvidence(slug, {
    target_id: filterTarget || undefined,
    classification: filterClassification || undefined,
    requires_review: filterNeedsReview ? true : undefined,
  });
  const verifyEvidence = useVerifyEvidence(slug);
  const createEvidence = useCreateEvidence(slug);
  const redactEvidence = useRedactEvidence(slug);
  const reviewEvidence = useReviewEvidence(slug);
  const purgeEvidence = usePurgeEvidence(slug);
  const placeLegalHold = usePlaceEvidenceLegalHold(slug);

  const [text, setText] = useState("");
  const [artifactType, setArtifactType] =
    useState<ArtifactType>("LOG");
  const [classification, setClassification] =
    useState<Classification>("INTERNAL");
  const [captureTargetId, setCaptureTargetId] = useState("");
  const [captureError, setCaptureError] = useState<string | null>(null);
  const [verification, setVerification] = useState<Record<string, string>>({});
  const [downloadError, setDownloadError] = useState<string | null>(null);
  const [workflowMessage, setWorkflowMessage] = useState<string | null>(null);
  const [purgeReason, setPurgeReason] = useState("Retention period elapsed.");
  const [holdReason, setHoldReason] = useState("Evidence preservation hold");
  const [originalReason, setOriginalReason] = useState("");
  const [viewingArtifact, setViewingArtifact] =
    useState<EvidenceArtifact | null>(null);

  const artifacts = evidenceQuery.data?.results ?? [];
  const targets = targetsQuery.data?.results ?? [];
  const targetsById = new Map(targets.map((target) => [target.id, target]));
  const labelForTarget = (targetId: string | null) => {
    if (!targetId) return null;
    const target = targetsById.get(targetId);
    if (!target) return `Target: ${targetId}`;
    const identifier = `${target.kind}:${target.identifier}`;
    return target.name.trim()
      ? `Target: ${target.name.trim()} (${identifier})`
      : `Target: ${identifier}`;
  };

  async function handleCapture(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setCaptureError(null);
    try {
      await createEvidence.mutateAsync({
        text,
        media_type: "text/plain; charset=utf-8",
        artifact_type: artifactType,
        classification,
        target_id: captureTargetId || null,
      });
      setText("");
    } catch (error) {
      setCaptureError(getErrorMessage(error));
    }
  }

  async function handleVerify(evidenceId: string) {
    try {
      const result = await verifyEvidence.mutateAsync(evidenceId);
      setVerification((previous) => ({
        ...previous,
        [evidenceId]: result.valid
          ? `Integrity verified ${formatDateTime(result.checked_at)}`
          : `Integrity mismatch: ${result.reason}`,
      }));
    } catch (error) {
      setVerification((previous) => ({
        ...previous,
        [evidenceId]: getErrorMessage(error),
      }));
    }
  }

  async function handleRedact(evidenceId: string) {
    setWorkflowMessage(null);
    try {
      const derivative = await redactEvidence.mutateAsync({
        evidenceId,
        reason: "Generated redacted derivative from evidence browser.",
      });
      setWorkflowMessage(`Created redacted derivative ${derivative.id}.`);
    } catch (error) {
      setWorkflowMessage(getErrorMessage(error));
    }
  }

  async function handleReview(evidenceId: string) {
    setWorkflowMessage(null);
    try {
      await reviewEvidence.mutateAsync({
        evidenceId,
        input: {
          decision: "ACKNOWLEDGED",
          rationale: "Reviewed in evidence browser.",
        },
      });
      setWorkflowMessage("Sensitive-data findings acknowledged.");
    } catch (error) {
      setWorkflowMessage(getErrorMessage(error));
    }
  }

  async function handleLegalHold(evidenceId: string) {
    setWorkflowMessage(null);
    try {
      const hold = await placeLegalHold.mutateAsync({
        artifact_id: evidenceId,
        reason: holdReason.trim() || "Evidence preservation hold",
      });
      setWorkflowMessage(`Legal hold ${hold.id} placed; purge is blocked.`);
    } catch (error) {
      setWorkflowMessage(getErrorMessage(error));
    }
  }

  async function handlePurge(evidenceId: string) {
    setWorkflowMessage(null);
    try {
      const result = await purgeEvidence.mutateAsync({
        evidenceId,
        input: { reason: purgeReason.trim() || "Retention period elapsed." },
      });
      setWorkflowMessage(
        result.approval_id
          ? `Purge requires approval ${result.approval_id}.`
          : "Evidence purged after integrity verification.",
      );
    } catch (error) {
      setWorkflowMessage(getErrorMessage(error));
    }
  }

  async function handleOriginalAccess(evidenceId: string, filename: string) {
    setWorkflowMessage(null);
    if (!originalReason.trim()) {
      setWorkflowMessage("Enter a reason before accessing original evidence.");
      return;
    }
    try {
      const blob = await metisApi.downloadEvidenceContent(slug, evidenceId, {
        original: true,
        reason: originalReason.trim(),
      });
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement("a");
      anchor.href = url;
      anchor.download = filename;
      anchor.click();
      URL.revokeObjectURL(url);
      setWorkflowMessage("Original evidence access recorded in the audit trail.");
    } catch (error) {
      setWorkflowMessage(getErrorMessage(error));
    }
  }

  async function handleDownload(evidenceId: string, filename: string) {
    setDownloadError(null);
    try {
      const blob = await metisApi.downloadEvidenceContent(slug, evidenceId);
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement("a");
      anchor.href = url;
      anchor.download = filename;
      anchor.click();
      URL.revokeObjectURL(url);
    } catch (error) {
      setDownloadError(getErrorMessage(error));
    }
  }

  if (!slug) {
    return (
      <ErrorState
        title="Engagement not specified"
        message="Choose an engagement before browsing evidence."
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
        title="Evidence browser"
        description="Integrity-checkable artifacts with provenance, sensitivity classification, redaction status, and target/task/finding links."
      />

      <div className="grid gap-6 lg:grid-cols-2">
        <Card title="Capture evidence">
          {captureError && (
            <div className="mb-3">
              <InlineAlert message={captureError} />
            </div>
          )}
          <form
            className="space-y-3"
            onSubmit={(event) => void handleCapture(event)}
          >
            <div>
              <label
                htmlFor="evidence-text"
                className="mb-1 block text-sm font-medium text-slate-700"
              >
                Evidence content
              </label>
              <textarea
                id="evidence-text"
                value={text}
                onChange={(event) => setText(event.target.value)}
                required
                rows={4}
                className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
              />
            </div>
            <div className="grid gap-3 sm:grid-cols-3">
              <div>
                <label
                  htmlFor="evidence-artifact-type"
                  className="mb-1 block text-sm font-medium text-slate-700"
                >
                  Artifact type
                </label>
                <select
                  id="evidence-artifact-type"
                  value={artifactType}
                  onChange={(event) =>
                    setArtifactType(event.target.value as ArtifactType)
                  }
                  className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
                >
                  {artifactTypes.map((value) => (
                    <option key={value} value={value}>
                      {value}
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label
                  htmlFor="evidence-classification"
                  className="mb-1 block text-sm font-medium text-slate-700"
                >
                  Classification
                </label>
                <select
                  id="evidence-classification"
                  value={classification}
                  onChange={(event) =>
                    setClassification(event.target.value as Classification)
                  }
                  className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
                >
                  {classifications.map((value) => (
                    <option key={value} value={value}>
                      {value}
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label
                  htmlFor="evidence-target"
                  className="mb-1 block text-sm font-medium text-slate-700"
                >
                  Target
                </label>
                <select
                  id="evidence-target"
                  value={captureTargetId}
                  onChange={(event) => setCaptureTargetId(event.target.value)}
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
            </div>
            <Button type="submit" disabled={createEvidence.isPending}>
              {createEvidence.isPending ? "Capturing…" : "Capture evidence"}
            </Button>
          </form>
        </Card>

        <Card
          title="Filter artifacts"
          description="Filter by linked target or classification."
        >
          <div className="grid gap-3 sm:grid-cols-2">
            <div>
              <label
                htmlFor="evidence-filter-target"
                className="mb-1 block text-sm font-medium text-slate-700"
              >
                Linked target
              </label>
              <select
                id="evidence-filter-target"
                value={filterTarget}
                onChange={(event) => setFilterTarget(event.target.value)}
                className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
              >
                <option value="">All targets</option>
                {targets.map((target) => (
                  <option key={target.id} value={target.id}>
                    {target.kind}:{target.identifier}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label
                htmlFor="evidence-filter-classification"
                className="mb-1 block text-sm font-medium text-slate-700"
              >
                Classification
              </label>
              <select
                id="evidence-filter-classification"
                value={filterClassification}
                onChange={(event) =>
                  setFilterClassification(event.target.value)
                }
                className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
              >
                <option value="">All classifications</option>
                {classifications.map((value) => (
                  <option key={value} value={value}>
                    {value}
                  </option>
                ))}
              </select>
            </div>
          </div>
          <div className="mt-3 space-y-2">
            <label className="flex items-center gap-2 text-sm text-slate-700">
              <input
                type="checkbox"
                checked={filterNeedsReview}
                onChange={(event) => setFilterNeedsReview(event.target.checked)}
              />
              Needs sensitive-data review
            </label>
            <div className="grid gap-2 sm:grid-cols-3">
              <div>
                <label
                  htmlFor="evidence-hold-reason"
                  className="mb-1 block text-xs font-medium text-slate-600"
                >
                  Legal hold reason
                </label>
                <input
                  id="evidence-hold-reason"
                  value={holdReason}
                  onChange={(event) => setHoldReason(event.target.value)}
                  className="w-full rounded-md border border-slate-300 px-2 py-1 text-xs"
                />
              </div>
              <div>
                <label
                  htmlFor="evidence-purge-reason"
                  className="mb-1 block text-xs font-medium text-slate-600"
                >
                  Purge reason
                </label>
                <input
                  id="evidence-purge-reason"
                  value={purgeReason}
                  onChange={(event) => setPurgeReason(event.target.value)}
                  className="w-full rounded-md border border-slate-300 px-2 py-1 text-xs"
                />
              </div>
              <div>
                <label
                  htmlFor="evidence-original-reason"
                  className="mb-1 block text-xs font-medium text-slate-600"
                >
                  Original access reason
                </label>
                <input
                  id="evidence-original-reason"
                  value={originalReason}
                  onChange={(event) => setOriginalReason(event.target.value)}
                  className="w-full rounded-md border border-slate-300 px-2 py-1 text-xs"
                />
              </div>
            </div>
          </div>
          {downloadError && (
            <div className="mt-3">
              <InlineAlert message={downloadError} />
            </div>
          )}
          {workflowMessage && (
            <div className="mt-3">
              <InlineAlert message={workflowMessage} />
            </div>
          )}
        </Card>
      </div>

      <div className="mt-6">
        <Card title="Artifacts">
          {evidenceQuery.isLoading && (
            <LoadingState label="Loading evidence…" />
          )}
          {evidenceQuery.isError && (
            <ErrorState
              title="Could not load evidence"
              message={getErrorMessage(evidenceQuery.error)}
              onRetry={() => void evidenceQuery.refetch()}
            />
          )}
          {evidenceQuery.data && artifacts.length === 0 && (
            <EmptyState
              title="No evidence artifacts"
              description="Captured tool output, agent output, and analyst evidence will appear here."
            />
          )}
          {artifacts.length > 0 && (
            <ul className="space-y-3" aria-label="Evidence artifacts">
              {artifacts.map((artifact) => {
                const targetLabel = labelForTarget(artifact.target_id);
                return (
                <li
                  key={artifact.id}
                  className="rounded-md border border-slate-200 p-4"
                >
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono text-sm text-slate-900">
                      {artifact.artifact_type}
                    </span>
                    {artifact.tool_id && (
                      <span
                        className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-xs text-slate-700"
                        title={`Creating tool: ${artifact.tool_id}${
                          artifact.tool_version
                            ? ` ${artifact.tool_version}`
                            : ""
                        }`}
                      >
                        {artifact.tool_id}
                      </span>
                    )}
                    {targetLabel && (
                      <span
                        className="rounded bg-sky-50 px-1.5 py-0.5 text-xs text-sky-800"
                        title={artifact.target_id ?? undefined}
                      >
                        {targetLabel}
                      </span>
                    )}
                    <StatusBadge value={artifact.classification} />
                    <StatusBadge value={artifact.redaction_status} />
                    <StatusBadge value={artifact.capture_source} />
                    {artifact.scan_status && (
                      <StatusBadge value={artifact.scan_status} />
                    )}
                    {artifact.requires_review && (
                      <StatusBadge value="NEEDS_REVIEW" />
                    )}
                    {artifact.legal_hold && (
                      <StatusBadge value="LEGAL_HOLD" />
                    )}
                    {artifact.purged_at && (
                      <StatusBadge value="PURGED" />
                    )}
                  </div>
                  <p className="mt-1 text-xs text-slate-500">
                    {artifact.media_type} · {artifact.size_bytes} bytes · sha256{" "}
                    <span className="break-all font-mono">
                      {artifact.sha256}
                    </span>
                  </p>
                  <p className="mt-1 text-xs text-slate-500">
                    Captured by {artifact.captured_by ?? "system"} ·{" "}
                    {formatDateTime(artifact.created_at)}
                    {artifact.task_id ? ` · task ${artifact.task_id}` : ""}
                    {artifact.finding_id
                      ? ` · finding ${artifact.finding_id}`
                      : ""}
                    {artifact.endpoint_id
                      ? ` · endpoint ${artifact.endpoint_id}`
                      : ""}
                    {artifact.agent_run_id
                      ? ` · agent run ${artifact.agent_run_id}`
                      : ""}
                    {artifact.retention_expires_at
                      ? ` · retention until ${formatDateTime(artifact.retention_expires_at)}`
                      : ""}
                    {artifact.export_safe === false
                      ? " · export blocked pending safe-export review"
                      : ""}
                  </p>
                  {verification[artifact.id] && (
                    <p className="mt-1 text-xs text-emerald-800">
                      {verification[artifact.id]}
                    </p>
                  )}
                  <div className="mt-3 flex flex-wrap gap-2">
                    <Button
                      variant="secondary"
                      onClick={() => setViewingArtifact(artifact)}
                    >
                      View content
                    </Button>
                    <Button
                      variant="secondary"
                      onClick={() => void handleVerify(artifact.id)}
                      disabled={verifyEvidence.isPending}
                    >
                      Verify integrity
                    </Button>
                    <Button
                      variant="secondary"
                      onClick={() =>
                        void handleDownload(
                          artifact.id,
                          `${artifact.id}.${artifact.artifact_type.toLowerCase()}`,
                        )
                      }
                    >
                      Download
                    </Button>
                    {!artifact.purged_at &&
                      (artifact.redaction_status === "ORIGINAL" ||
                        artifact.redaction_status === "PENDING" ||
                        artifact.requires_review) && (
                        <Button
                          variant="secondary"
                          onClick={() => void handleRedact(artifact.id)}
                          disabled={redactEvidence.isPending}
                        >
                          Create redacted derivative
                        </Button>
                      )}
                    {!artifact.purged_at && artifact.requires_review && (
                      <Button
                        variant="secondary"
                        onClick={() => void handleReview(artifact.id)}
                        disabled={reviewEvidence.isPending}
                      >
                        Acknowledge findings
                      </Button>
                    )}
                    {!artifact.purged_at && !artifact.legal_hold && (
                      <Button
                        variant="secondary"
                        onClick={() => void handleLegalHold(artifact.id)}
                        disabled={placeLegalHold.isPending}
                      >
                        Place legal hold
                      </Button>
                    )}
                    {!artifact.purged_at && (
                      <Button
                        variant="secondary"
                        onClick={() => void handlePurge(artifact.id)}
                        disabled={purgeEvidence.isPending}
                      >
                        Request purge
                      </Button>
                    )}
                    <Button
                      variant="secondary"
                      onClick={() =>
                        void handleOriginalAccess(
                          artifact.id,
                          `${artifact.id}.original.bin`,
                        )
                      }
                    >
                      Access original
                    </Button>
                  </div>
                </li>
                );
              })}
            </ul>
          )}
        </Card>
      </div>

      {viewingArtifact && (
        <EvidenceContentDialog
          slug={slug}
          artifact={viewingArtifact}
          onClose={() => setViewingArtifact(null)}
        />
      )}
    </>
  );
}
