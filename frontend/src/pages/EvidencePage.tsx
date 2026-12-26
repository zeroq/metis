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
  const evidenceQuery = useEvidence(slug, {
    target_id: filterTarget || undefined,
    classification: filterClassification || undefined,
  });
  const verifyEvidence = useVerifyEvidence(slug);
  const createEvidence = useCreateEvidence(slug);

  const [text, setText] = useState("");
  const [artifactType, setArtifactType] =
    useState<ArtifactType>("LOG");
  const [classification, setClassification] =
    useState<Classification>("INTERNAL");
  const [captureTargetId, setCaptureTargetId] = useState("");
  const [captureError, setCaptureError] = useState<string | null>(null);
  const [verification, setVerification] = useState<Record<string, string>>({});
  const [downloadError, setDownloadError] = useState<string | null>(null);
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
          {downloadError && (
            <div className="mt-3">
              <InlineAlert message={downloadError} />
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
