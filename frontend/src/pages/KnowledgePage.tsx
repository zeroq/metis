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
  useCreateKnowledgeProposal,
  useKnowledgeEntries,
  useKnowledgeProposals,
  useReviewKnowledgeProposal,
  useSubmitKnowledgeProposal,
} from "../hooks/useMetisQueries";
import { getErrorMessage } from "../lib/errors";
import { formatDateTime } from "../lib/format";
import type {
  KnowledgeCategory,
  KnowledgeCreateInput,
  KnowledgeProposal,
} from "../types/api";

const categoryOptions: KnowledgeCategory[] = [
  "vulnerability-pattern",
  "testing-methodology",
  "technology",
  "payload-knowledge",
  "lesson-learned",
];

function ProposalCard({
  slug,
  proposal,
}: {
  slug: string;
  proposal: KnowledgeProposal;
}) {
  const reviewProposal = useReviewKnowledgeProposal(slug);
  const submitProposal = useSubmitKnowledgeProposal(slug);

  const [reviewDecision, setReviewDecision] = useState<
    "APPROVE" | "REJECT" | "REQUEST_CHANGES"
  >("APPROVE");
  const [reviewRationale, setReviewRationale] = useState("");
  const [error, setError] = useState<string | null>(null);

  const canReview = proposal.status === "PENDING_REVIEW";
  const canSubmit = proposal.status === "DRAFT";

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
      </div>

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

      {error && (
        <div className="mt-2">
          <InlineAlert message={error} />
        </div>
      )}
    </li>
  );
}

export function KnowledgePage() {
  const { slug } = useParams<{ slug: string }>();
  const engagementSlug = slug ?? "";

  const proposalsQuery = useKnowledgeProposals(engagementSlug);
  const entriesQuery = useKnowledgeEntries();
  const createProposal = useCreateKnowledgeProposal(engagementSlug);

  const [entryId, setEntryId] = useState("");
  const [version, setVersion] = useState("1.0.0");
  const [title, setTitle] = useState("");
  const [category, setCategory] =
    useState<KnowledgeCategory>("vulnerability-pattern");
  const [summary, setSummary] = useState("");
  const [content, setContent] = useState("");
  const [createError, setCreateError] = useState<string | null>(null);

  if (!slug) {
    return (
      <ErrorState
        title="Engagement not specified"
        message="Return to the engagement list and choose an engagement."
      />
    );
  }

  if (proposalsQuery.isLoading || entriesQuery.isLoading) {
    return <LoadingState label="Loading knowledge…" />;
  }

  if (proposalsQuery.isError || entriesQuery.isError) {
    return (
      <ErrorState
        title="Could not load knowledge"
        message={getErrorMessage(proposalsQuery.error ?? entriesQuery.error)}
        onRetry={() => {
          void proposalsQuery.refetch();
          void entriesQuery.refetch();
        }}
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
      submit: true,
    };
    try {
      await createProposal.mutateAsync(input);
      setEntryId("");
      setVersion("1.0.0");
      setTitle("");
      setSummary("");
      setContent("");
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
        {entries.length === 0 ? (
          <EmptyState
            title="No published entries"
            description={
              <>
                Approved knowledge entries appear here. Submit and have a
                reviewer approve proposals to populate the knowledge base.
              </>
            }
          />
        ) : (
          <ul
            className="divide-y divide-slate-200"
            aria-label="Published knowledge entries"
          >
            {entries.map((entry) => (
              <li key={entry.id} className="py-4">
                <div className="flex items-baseline gap-2">
                  <h3 className="text-sm font-medium text-slate-900">
                    {entry.title}
                  </h3>
                  <StatusBadge value="PUBLISHED" />
                </div>
                <p className="mt-1 text-xs text-slate-500">
                  {entry.id} · v{entry.version} · {entry.category}
                </p>
                <p className="mt-1 text-sm text-slate-700">{entry.summary}</p>
                <p className="mt-1 break-all text-xs text-slate-500">
                  Path: {entry.path} · Commit: {entry.commit_hash || "—"}
                </p>
                {entry.provenance && (
                  <p className="mt-1 text-xs text-slate-500">
                    Source: {entry.provenance.source || "—"} · Curated by:{" "}
                    {entry.provenance.curated_by || "—"}
                  </p>
                )}
              </li>
            ))}
          </ul>
        )}
      </Card>
    </>
  );
}
