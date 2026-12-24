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
  useAssignKnowledgeProposal,
  useCreateKnowledgeProposal,
  useFlagKnowledgeRevalidationDue,
  useKnowledgeEntries,
  useKnowledgeProposalDiff,
  useKnowledgeProposals,
  useKnowledgeReviewers,
  useRetireKnowledgeProposal,
  useRevalidateKnowledgeProposal,
  useReviewKnowledgeProposal,
  useSubmitKnowledgeProposal,
} from "../hooks/useMetisQueries";
import { getErrorMessage } from "../lib/errors";
import { formatDateTime } from "../lib/format";
import type {
  KnowledgeCategory,
  KnowledgeCreateInput,
  KnowledgeEntry,
  KnowledgeProposal,
} from "../types/api";

const categoryOptions: KnowledgeCategory[] = [
  "vulnerability-pattern",
  "testing-methodology",
  "technology",
  "payload-knowledge",
  "lesson-learned",
];

const lifecycleOptions = [
  { value: "active", label: "Active" },
  { value: "published", label: "Published" },
  { value: "revalidation_due", label: "Revalidation due" },
  { value: "superseded", label: "Superseded" },
  { value: "retired", label: "Retired" },
  { value: "all", label: "All versions" },
];

function ProposalDiffPanel({
  slug,
  proposalId,
}: {
  slug: string;
  proposalId: string;
}) {
  const diffQuery = useKnowledgeProposalDiff(slug, proposalId);
  if (diffQuery.isLoading) {
    return <p className="mt-2 text-xs text-slate-500">Comparing versions…</p>;
  }
  if (diffQuery.isError) {
    return (
      <div className="mt-2">
        <InlineAlert message={getErrorMessage(diffQuery.error)} />
      </div>
    );
  }
  const diff = diffQuery.data;
  if (!diff) return null;
  const changedFields = Object.entries(diff.changes).filter(
    ([, change]) => change.changed,
  );
  return (
    <div
      className="mt-3 rounded-md border border-slate-200 bg-slate-50 p-3 text-xs"
      aria-label={`Proposal diff ${proposalId}`}
    >
      <p className="font-medium text-slate-800">
        {diff.is_new
          ? "New entry (no published version yet)"
          : `Changes against published v${diff.published_version}`}
      </p>
      {!diff.is_new && changedFields.length > 0 && (
        <ul className="mt-2 space-y-1">
          {changedFields.map(([field, change]) => (
            <li key={field} className="text-slate-700">
              <span className="font-semibold">{field}:</span>{" "}
              {Array.isArray(change.before) || typeof change.before === "object"
                ? JSON.stringify(change.before)
                : String(change.before ?? "—")}{" "}
              →{" "}
              {Array.isArray(change.after) || typeof change.after === "object"
                ? JSON.stringify(change.after)
                : String(change.after ?? "—")}
            </li>
          ))}
        </ul>
      )}
      {diff.content_diff.length > 0 && (
        <pre
          aria-label="Content diff"
          className="mt-2 max-h-48 overflow-auto whitespace-pre-wrap rounded bg-white p-2 font-mono text-[11px] text-slate-800"
        >
          {diff.content_diff.join("\n")}
        </pre>
      )}
      {diff.prior_versions.length > 0 && (
        <div className="mt-2">
          <p className="font-medium text-slate-700">Prior published versions</p>
          <ul className="mt-1 space-y-1 text-slate-600">
            {diff.prior_versions.map((prior) => (
              <li key={`${prior.version}-${prior.git_commit_hash ?? prior.commit_hash ?? ""}`}>
                v{prior.version} · {prior.title} ·{" "}
                {(prior.git_commit_hash ?? prior.commit_hash ?? "—").slice(0, 12)}
                {prior.status ? ` · ${prior.status}` : ""}
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}

function ProposalCard({
  slug,
  proposal,
}: {
  slug: string;
  proposal: KnowledgeProposal;
}) {
  const reviewProposal = useReviewKnowledgeProposal(slug);
  const submitProposal = useSubmitKnowledgeProposal(slug);
  const assignProposal = useAssignKnowledgeProposal(slug);
  const retireProposal = useRetireKnowledgeProposal(slug);
  const revalidateProposal = useRevalidateKnowledgeProposal(slug);
  const flagDue = useFlagKnowledgeRevalidationDue(slug);
  const reviewersQuery = useKnowledgeReviewers(slug);

  const [reviewDecision, setReviewDecision] = useState<
    "APPROVE" | "REJECT" | "REQUEST_CHANGES"
  >("APPROVE");
  const [reviewRationale, setReviewRationale] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [showDiff, setShowDiff] = useState(false);
  const [assignedReviewer, setAssignedReviewer] = useState(
    proposal.assigned_reviewer ?? "",
  );
  const [owner, setOwner] = useState(
    proposal.owner ?? proposal.submitted_by ?? "",
  );
  const [retireRationale, setRetireRationale] = useState("");
  const [revalidateRationale, setRevalidateRationale] = useState("");

  const canReview = proposal.status === "PENDING_REVIEW";
  const canSubmit = proposal.status === "DRAFT";
  const canRetire =
    proposal.status === "PUBLISHED" || proposal.status === "REVALIDATION_DUE";
  const canRevalidate = canRetire;
  const canFlagDue = proposal.status === "PUBLISHED";

  async function handleReview() {
    setError(null);
    try {
      await reviewProposal.mutateAsync({
        proposalId: proposal.id,
        input: { decision: reviewDecision, rationale: reviewRationale },
      });
      setReviewRationale("");
    } catch (err) {
      setError(getErrorMessage(err));
    }
  }

  async function handleSubmit() {
    setError(null);
    try {
      await submitProposal.mutateAsync(proposal.id);
    } catch (err) {
      setError(getErrorMessage(err));
    }
  }

  async function handleAssign() {
    setError(null);
    try {
      await assignProposal.mutateAsync({
        proposalId: proposal.id,
        input: { assigned_reviewer: assignedReviewer, owner },
      });
    } catch (err) {
      setError(getErrorMessage(err));
    }
  }

  async function handleRetire() {
    setError(null);
    if (!retireRationale.trim()) {
      setError("A retirement rationale is required.");
      return;
    }
    try {
      await retireProposal.mutateAsync({
        proposalId: proposal.id,
        input: { rationale: retireRationale },
      });
      setRetireRationale("");
    } catch (err) {
      setError(getErrorMessage(err));
    }
  }

  async function handleRevalidate() {
    setError(null);
    try {
      await revalidateProposal.mutateAsync({
        proposalId: proposal.id,
        input: { rationale: revalidateRationale },
      });
      setRevalidateRationale("");
    } catch (err) {
      setError(getErrorMessage(err));
    }
  }

  async function handleFlagDue() {
    setError(null);
    try {
      await flagDue.mutateAsync({
        proposalId: proposal.id,
        input: { rationale: revalidateRationale },
      });
    } catch (err) {
      setError(getErrorMessage(err));
    }
  }

  return (
    <li className="py-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-baseline gap-2">
            <h3 className="font-medium text-slate-900">{proposal.title}</h3>
            <StatusBadge value={proposal.status} />
          </div>
          <p className="mt-1 text-xs text-slate-500">
            {proposal.entry_id} · v{proposal.version} ·{" "}
            {proposal.category_name}
          </p>
          <p className="mt-1 text-sm text-slate-700">{proposal.summary}</p>
          {proposal.review_rationale && (
            <p className="mt-1 text-xs text-slate-500">
              Review rationale: {proposal.review_rationale}
            </p>
          )}
          {(proposal.owner || proposal.assigned_reviewer) && (
            <p className="mt-1 text-xs text-slate-500">
              Owner: {proposal.owner || "—"} · Reviewer:{" "}
              {proposal.assigned_reviewer || "Unassigned"}
              {proposal.assigned_by ? ` (assigned by ${proposal.assigned_by})` : ""}
            </p>
          )}
          {proposal.last_revalidated_at && (
            <p className="mt-1 text-xs text-slate-500">
              Last revalidated {formatDateTime(proposal.last_revalidated_at)}
              {proposal.review_due_at
                ? ` · next review due ${formatDateTime(proposal.review_due_at)}`
                : ""}
            </p>
          )}
          {proposal.retired_at && (
            <p className="mt-1 text-xs text-slate-500">
              Retired {formatDateTime(proposal.retired_at)} by{" "}
              {proposal.retired_by}: {proposal.retirement_rationale}
            </p>
          )}
          {proposal.submitted_by && (
            <p className="mt-1 text-xs text-slate-500">
              Submitted by {proposal.submitted_by} at{" "}
              {formatDateTime(proposal.submitted_at)}
            </p>
          )}
          {proposal.reviewed_by && (
            <p className="mt-1 text-xs text-slate-500">
              Reviewed by {proposal.reviewed_by} at {proposal.reviewed_at}
            </p>
          )}
          {proposal.git_commit_hash && (
            <p className="mt-1 break-all text-xs text-slate-500">
              Git commit: {proposal.git_commit_hash} · {proposal.git_path}
            </p>
          )}
        </div>
        <Button variant="secondary" onClick={() => setShowDiff((value) => !value)}>
          {showDiff ? "Hide Diff" : "View Diff"}
        </Button>
      </div>

      {showDiff && (
        <ProposalDiffPanel slug={slug} proposalId={proposal.id} />
      )}

      {canSubmit && (
        <div className="mt-3">
          <Button
            variant="secondary"
            onClick={() => void handleSubmit()}
            disabled={submitProposal.isPending}
          >
            {submitProposal.isPending ? "Submitting…" : "Submit for Review"}
          </Button>
        </div>
      )}

      <div className="mt-3 flex flex-wrap items-end gap-2">
        <div>
          <label
            className="mb-1 block text-xs text-slate-600"
            htmlFor={`assign-reviewer-${proposal.id}`}
          >
            Assigned Reviewer
          </label>
          <select
            id={`assign-reviewer-${proposal.id}`}
            value={assignedReviewer}
            onChange={(event) => setAssignedReviewer(event.target.value)}
            className="rounded-md border border-slate-300 px-2 py-1.5 text-sm"
          >
            <option value="">Unassigned</option>
            {(reviewersQuery.data ?? []).map((reviewer) => (
              <option key={reviewer.username} value={reviewer.username}>
                {reviewer.username} ({reviewer.role})
              </option>
            ))}
            {assignedReviewer &&
              !(reviewersQuery.data ?? []).some(
                (reviewer) => reviewer.username === assignedReviewer,
              ) && (
                <option value={assignedReviewer}>{assignedReviewer}</option>
              )}
          </select>
        </div>
        <div>
          <label
            className="mb-1 block text-xs text-slate-600"
            htmlFor={`assign-owner-${proposal.id}`}
          >
            Owner
          </label>
          <input
            id={`assign-owner-${proposal.id}`}
            value={owner}
            onChange={(event) => setOwner(event.target.value)}
            className="w-40 rounded-md border border-slate-300 px-2 py-1.5 text-sm"
          />
        </div>
        <Button
          variant="secondary"
          onClick={() => void handleAssign()}
          disabled={assignProposal.isPending}
        >
          Assign
        </Button>
      </div>

      {canReview && (
        <div className="mt-3 flex flex-wrap items-end gap-2">
          <div>
            <label
              className="mb-1 block text-xs text-slate-600"
              htmlFor={`decision-${proposal.id}`}
            >
              Decision
            </label>
            <select
              id={`decision-${proposal.id}`}
              value={reviewDecision}
              onChange={(event) =>
                setReviewDecision(
                  event.target.value as
                    | "APPROVE"
                    | "REJECT"
                    | "REQUEST_CHANGES",
                )
              }
              className="rounded-md border border-slate-300 px-2 py-1.5 text-sm"
            >
              <option value="APPROVE">Approve</option>
              <option value="REJECT">Reject</option>
              <option value="REQUEST_CHANGES">Request changes</option>
            </select>
          </div>
          <div>
            <label
              className="mb-1 block text-xs text-slate-600"
              htmlFor={`rationale-${proposal.id}`}
            >
              Rationale
            </label>
            <input
              id={`rationale-${proposal.id}`}
              value={reviewRationale}
              onChange={(event) => setReviewRationale(event.target.value)}
              className="w-56 rounded-md border border-slate-300 px-2 py-1.5 text-sm"
              placeholder={
                reviewDecision === "APPROVE" ? "Optional" : "Required"
              }
            />
          </div>
          <Button
            onClick={() => void handleReview()}
            disabled={
              reviewProposal.isPending ||
              (reviewDecision !== "APPROVE" && !reviewRationale.trim())
            }
          >
            {reviewProposal.isPending ? "Reviewing…" : "Submit Review"}
          </Button>
        </div>
      )}

      {(canRetire || canRevalidate) && (
        <div className="mt-3 flex flex-wrap items-end gap-2">
          <div>
            <label
              className="mb-1 block text-xs text-slate-600"
              htmlFor={`lifecycle-rationale-${proposal.id}`}
            >
              Lifecycle rationale
            </label>
            <input
              id={`lifecycle-rationale-${proposal.id}`}
              value={revalidateRationale}
              onChange={(event) => setRevalidateRationale(event.target.value)}
              placeholder="Revalidation / flag reason"
              className="w-56 rounded-md border border-slate-300 px-2 py-1.5 text-sm"
            />
          </div>
          {canRevalidate && (
            <Button
              variant="secondary"
              onClick={() => void handleRevalidate()}
              disabled={revalidateProposal.isPending}
            >
              Revalidate
            </Button>
          )}
          {canFlagDue && (
            <Button
              variant="secondary"
              onClick={() => void handleFlagDue()}
              disabled={flagDue.isPending}
            >
              Flag Revalidation Due
            </Button>
          )}
          <div>
            <label
              className="mb-1 block text-xs text-slate-600"
              htmlFor={`retire-rationale-${proposal.id}`}
            >
              Retirement rationale
            </label>
            <input
              id={`retire-rationale-${proposal.id}`}
              value={retireRationale}
              onChange={(event) => setRetireRationale(event.target.value)}
              className="w-56 rounded-md border border-slate-300 px-2 py-1.5 text-sm"
            />
          </div>
          <Button
            variant="danger"
            onClick={() => void handleRetire()}
            disabled={retireProposal.isPending || !retireRationale.trim()}
          >
            Retire
          </Button>
        </div>
      )}

      {error && (
        <div className="mt-2">
          <InlineAlert message={error} />
        </div>
      )}
    </li>
  );
}

function CatalogEntryRow({
  entry,
  slug,
}: {
  entry: KnowledgeEntry;
  slug: string;
}) {
  const lifecycle = entry.lifecycle_status ?? "PUBLISHED";
  return (
    <li className="py-4">
      <div className="flex flex-wrap items-baseline gap-2">
        <h3 className="text-sm font-medium text-slate-900">{entry.title}</h3>
        <StatusBadge value={lifecycle} />
      </div>
      <p className="mt-1 text-xs text-slate-500">
        {entry.id} · v{entry.version} · {entry.category}
        {entry.tags.length > 0 ? ` · tags: ${entry.tags.join(", ")}` : ""}
      </p>
      <p className="mt-1 text-sm text-slate-700">{entry.summary}</p>
      <p className="mt-1 break-all text-xs text-slate-500">
        Path: {entry.path} · Commit: {entry.commit_hash || "—"}
      </p>
      {(entry.owner || entry.assigned_reviewer) && (
        <p className="mt-1 text-xs text-slate-500">
          Owner: {entry.owner || "—"} · Reviewer:{" "}
          {entry.assigned_reviewer || "—"}
        </p>
      )}
      {entry.review_due_at && (
        <p className="mt-1 text-xs text-slate-500">
          Last revalidated:{" "}
          {entry.last_revalidated_at
            ? formatDateTime(entry.last_revalidated_at)
            : "—"}{" "}
          · Review due: {formatDateTime(entry.review_due_at)}
        </p>
      )}
      {entry.lifecycle_status === "RETIRED" && (
        <p className="mt-1 text-xs text-slate-500">
          Retired {entry.retired_at ? formatDateTime(entry.retired_at) : ""} by{" "}
          {entry.retired_by || "—"}: {entry.retirement_rationale || ""}
        </p>
      )}
      {entry.provenance && (
        <p className="mt-1 text-xs text-slate-500">
          Source: {entry.provenance.source || "—"} · Curated by:{" "}
          {entry.provenance.curated_by || "—"}
        </p>
      )}
      {entry.lifecycle_status &&
        ["PUBLISHED", "REVALIDATION_DUE"].includes(entry.lifecycle_status) &&
        entry.proposal_id && (
          <p className="mt-1 text-xs text-slate-500">
            Manage lifecycle from the{" "}
            <Link
              to={`/engagements/${encodeURIComponent(slug)}/knowledge`}
              className="text-sky-700 hover:underline"
            >
              proposal list
            </Link>
            .
          </p>
        )}
    </li>
  );
}

export function KnowledgePage() {
  const { slug } = useParams<{ slug: string }>();
  const engagementSlug = slug ?? "";

  const proposalsQuery = useKnowledgeProposals(engagementSlug);
  const createProposal = useCreateKnowledgeProposal(engagementSlug);

  const [catalogQuery, setCatalogQuery] = useState("");
  const [catalogCategory, setCatalogCategory] = useState("");
  const [catalogTag, setCatalogTag] = useState("");
  const [catalogLifecycle, setCatalogLifecycle] = useState("active");
  const entriesQuery = useKnowledgeEntries({
    q: catalogQuery.trim() || undefined,
    category: catalogCategory || undefined,
    tag: catalogTag.trim() || undefined,
    lifecycle: catalogLifecycle === "active" ? undefined : catalogLifecycle,
  });

  const [entryId, setEntryId] = useState("");
  const [version, setVersion] = useState("1.0.0");
  const [title, setTitle] = useState("");
  const [category, setCategory] =
    useState<KnowledgeCategory>("vulnerability-pattern");
  const [summary, setSummary] = useState("");
  const [content, setContent] = useState("");
  const [revalidationInterval, setRevalidationInterval] = useState("0");
  const [createError, setCreateError] = useState<string | null>(null);

  if (!slug) {
    return (
      <ErrorState
        title="Engagement not specified"
        message="Return to the engagement list and choose an engagement."
      />
    );
  }

  if (proposalsQuery.isLoading) {
    return <LoadingState label="Loading knowledge…" />;
  }

  if (proposalsQuery.isError) {
    return (
      <ErrorState
        title="Could not load knowledge"
        message={getErrorMessage(proposalsQuery.error)}
        onRetry={() => void proposalsQuery.refetch()}
      />
    );
  }

  const proposals = proposalsQuery.data ?? [];
  const entries = entriesQuery.data ?? [];

  async function handleCreate() {
    setCreateError(null);
    const input: KnowledgeCreateInput = {
      entry_id: entryId,
      version,
      title,
      category,
      summary,
      content,
      revalidation_interval_days: Number(revalidationInterval) || 0,
      submit: true,
    };
    try {
      await createProposal.mutateAsync(input);
      setEntryId("");
      setVersion("1.0.0");
      setTitle("");
      setSummary("");
      setContent("");
      setRevalidationInterval("0");
    } catch (error) {
      setCreateError(getErrorMessage(error));
    }
  }

  return (
    <>
      <p className="mb-3 text-sm">
        <Link
          to="/engagements"
          className="text-sky-700 hover:text-sky-900 hover:underline"
        >
          ← Back to engagements
        </Link>
      </p>

      <PageHeader
        title="Knowledge Base"
        description={`Knowledge proposals and published entries for engagement "${slug}"`}
      />

      <Card title="Create Knowledge Proposal" className="mb-4">
        <form
          onSubmit={(event) => {
            event.preventDefault();
            void handleCreate();
          }}
        >
          <div className="grid gap-3 sm:grid-cols-4">
            <div>
              <label
                className="mb-1 block text-xs font-medium text-slate-700"
                htmlFor="knowledge-entry-id"
              >
                Entry ID
              </label>
              <input
                id="knowledge-entry-id"
                value={entryId}
                onChange={(event) => setEntryId(event.target.value)}
                className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
                placeholder="sql-injection-pattern"
                required
              />
            </div>
            <div>
              <label
                className="mb-1 block text-xs font-medium text-slate-700"
                htmlFor="knowledge-version"
              >
                Version
              </label>
              <input
                id="knowledge-version"
                value={version}
                onChange={(event) => setVersion(event.target.value)}
                className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
                required
              />
            </div>
            <div>
              <label
                className="mb-1 block text-xs font-medium text-slate-700"
                htmlFor="knowledge-category"
              >
                Category
              </label>
              <select
                id="knowledge-category"
                value={category}
                onChange={(event) =>
                  setCategory(event.target.value as KnowledgeCategory)
                }
                className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
              >
                {categoryOptions.map((option) => (
                  <option key={option} value={option}>
                    {option}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label
                className="mb-1 block text-xs font-medium text-slate-700"
                htmlFor="knowledge-title"
              >
                Title
              </label>
              <input
                id="knowledge-title"
                value={title}
                onChange={(event) => setTitle(event.target.value)}
                className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
                required
              />
            </div>
            <div className="sm:col-span-4">
              <label
                className="mb-1 block text-xs font-medium text-slate-700"
                htmlFor="knowledge-summary"
              >
                Summary
              </label>
              <input
                id="knowledge-summary"
                value={summary}
                onChange={(event) => setSummary(event.target.value)}
                className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
                required
              />
            </div>
            <div className="sm:col-span-4">
              <label
                className="mb-1 block text-xs font-medium text-slate-700"
                htmlFor="knowledge-content"
              >
                Content
              </label>
              <textarea
                id="knowledge-content"
                value={content}
                onChange={(event) => setContent(event.target.value)}
                className="w-full resize-y rounded-md border border-slate-300 px-3 py-2 text-sm"
                rows={4}
                required
              />
            </div>
            <div>
              <label
                className="mb-1 block text-xs font-medium text-slate-700"
                htmlFor="knowledge-revalidation-interval"
              >
                Revalidation interval (days, 0 = default)
              </label>
              <input
                id="knowledge-revalidation-interval"
                type="number"
                min={0}
                max={3650}
                value={revalidationInterval}
                onChange={(event) => setRevalidationInterval(event.target.value)}
                className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
              />
            </div>
            <div>
              <Button type="submit" disabled={createProposal.isPending}>
                {createProposal.isPending ? "Creating…" : "Create Proposal"}
              </Button>
            </div>
          </div>
          {createError && (
            <div className="mt-3">
              <InlineAlert message={createError} />
            </div>
          )}
          <p className="mt-2 text-xs text-slate-500">
            Proposals are submitted for review. A reviewer must approve a
            proposal before it is published to the Git-backed knowledge base.
            Approving a newer version supersedes the previously published
            version.
          </p>
        </form>
      </Card>

      <Card title="Knowledge Proposals" className="mb-4">
        {proposals.length === 0 ? (
          <p className="text-sm text-slate-600">
            No proposals yet. Create one above to get started.
          </p>
        ) : (
          <ul
            className="divide-y divide-slate-200"
            aria-label="Knowledge proposals"
          >
            {proposals.map((proposal) => (
              <ProposalCard
                key={proposal.id}
                slug={slug}
                proposal={proposal}
              />
            ))}
          </ul>
        )}
      </Card>

      <Card title="Published Knowledge Entries">
        <div className="mb-3 grid gap-2 sm:grid-cols-4">
          <div>
            <label
              htmlFor="catalog-search"
              className="mb-1 block text-xs font-medium text-slate-700"
            >
              Search catalog
            </label>
            <input
              id="catalog-search"
              value={catalogQuery}
              onChange={(event) => setCatalogQuery(event.target.value)}
              placeholder="Title, content, source, owner…"
              className="w-full rounded-md border border-slate-300 px-2 py-1.5 text-sm"
            />
          </div>
          <div>
            <label
              htmlFor="catalog-category"
              className="mb-1 block text-xs font-medium text-slate-700"
            >
              Category filter
            </label>
            <select
              id="catalog-category"
              value={catalogCategory}
              onChange={(event) => setCatalogCategory(event.target.value)}
              className="w-full rounded-md border border-slate-300 px-2 py-1.5 text-sm"
            >
              <option value="">All categories</option>
              {categoryOptions.map((option) => (
                <option key={option} value={option}>
                  {option}
                </option>
              ))}
            </select>
          </div>
          <div>
            <label
              htmlFor="catalog-tag"
              className="mb-1 block text-xs font-medium text-slate-700"
            >
              Tag filter
            </label>
            <input
              id="catalog-tag"
              value={catalogTag}
              onChange={(event) => setCatalogTag(event.target.value)}
              className="w-full rounded-md border border-slate-300 px-2 py-1.5 text-sm"
            />
          </div>
          <div>
            <label
              htmlFor="catalog-lifecycle"
              className="mb-1 block text-xs font-medium text-slate-700"
            >
              Lifecycle
            </label>
            <select
              id="catalog-lifecycle"
              value={catalogLifecycle}
              onChange={(event) => setCatalogLifecycle(event.target.value)}
              className="w-full rounded-md border border-slate-300 px-2 py-1.5 text-sm"
            >
              {lifecycleOptions.map((option) => (
                <option key={option.value} value={option.value}>
                  {option.label}
                </option>
              ))}
            </select>
          </div>
        </div>
        {entriesQuery.isLoading ? (
          <LoadingState label="Loading catalog…" />
        ) : entriesQuery.isError ? (
          <ErrorState
            title="Could not load knowledge catalog"
            message={getErrorMessage(entriesQuery.error)}
            onRetry={() => void entriesQuery.refetch()}
          />
        ) : entries.length === 0 ? (
          <EmptyState
            title="No published entries"
            description={
              <>
                Approved knowledge entries appear here. Submit and have a
                reviewer approve proposals, or adjust the catalog search and
                lifecycle filters.
              </>
            }
          />
        ) : (
          <ul
            className="divide-y divide-slate-200"
            aria-label="Published knowledge entries"
          >
            {entries.map((entry) => (
              <CatalogEntryRow
                key={`${entry.id}-${entry.version}-${entry.commit_hash}`}
                entry={entry}
                slug={slug}
              />
            ))}
          </ul>
        )}
      </Card>
    </>
  );
}
