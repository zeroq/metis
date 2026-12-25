import { useScopeRules } from "../hooks/useMetisQueries";
import { getErrorMessage } from "../lib/errors";
import { formatDateTime } from "../lib/format";
import type { ScopeRule, ScopeRuleInput } from "../types/api";
import { ScopeRuleForm } from "./ScopeRuleForm";
import { Button } from "./ui/Button";
import {
  EmptyState,
  ErrorState,
  LoadingState,
} from "./ui/StatePanels";
import { StatusBadge } from "./ui/StatusBadge";

interface ScopeEntriesListProps {
  slug: string;
  page: number;
  editingRuleId: string | null;
  updatePending: boolean;
  onPageChange: (page: number) => void;
  onStartEdit: (ruleId: string) => void;
  onCancelEdit: () => void;
  onUpdate: (ruleId: string, input: ScopeRuleInput) => Promise<void>;
  onRequestDelete: (rule: ScopeRule) => void;
}

export function ScopeEntriesList({
  slug,
  page,
  editingRuleId,
  updatePending,
  onPageChange,
  onStartEdit,
  onCancelEdit,
  onUpdate,
  onRequestDelete,
}: ScopeEntriesListProps) {
  const query = useScopeRules(slug, page);
  const rules = query.data?.results ?? [];

  const previousPage = () => onPageChange(Math.max(1, page - 1));
  const nextPage = () => onPageChange(page + 1);

  return (
    <>
      {query.isLoading && <LoadingState label="Loading scope rules…" />}
      {query.isError && (
        <ErrorState
          title="Could not load scope rules"
          message={getErrorMessage(query.error)}
          onRetry={() => void query.refetch()}
        />
      )}
      {query.data && rules.length === 0 && (
        <EmptyState
          title="No scope rules on this page"
          description="Scope defaults to deny until allowed targets are added."
          action={
            page > 1 ? (
              <Button variant="secondary" onClick={previousPage}>
                Previous page
              </Button>
            ) : undefined
          }
        />
      )}
      {query.data && rules.length > 0 && (
        <ul className="space-y-3" aria-label="Scope rules">
          {rules.map((rule) => (
            <li
              key={rule.id}
              className="rounded-md border border-slate-200 p-3"
            >
              {editingRuleId === rule.id ? (
                <ScopeRuleForm
                  initialValues={{
                    rule_type: rule.rule_type,
                    target_kind: rule.target_kind,
                    pattern: rule.pattern,
                    notes: rule.notes,
                  }}
                  isSubmitting={updatePending}
                  onSubmit={(input) => onUpdate(rule.id, input)}
                  onCancel={onCancelEdit}
                />
              ) : (
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <StatusBadge value={rule.rule_type} />
                      <span className="text-xs font-medium uppercase text-slate-500">
                        {rule.target_kind}
                      </span>
                    </div>
                    <p className="mt-2 break-all font-mono text-sm text-slate-900">
                      {rule.pattern}
                    </p>
                    {rule.notes && (
                      <p className="mt-1 text-sm text-slate-600">
                        {rule.notes}
                      </p>
                    )}
                    <p className="mt-1 text-xs text-slate-500">
                      Added by {rule.added_by ?? "system"} ·{" "}
                      <time dateTime={rule.created_at}>
                        {formatDateTime(rule.created_at)}
                      </time>
                    </p>
                  </div>
                  <div className="flex items-center gap-2">
                    <Button
                      variant="secondary"
                      aria-label={`Edit scope rule ${rule.pattern}`}
                      onClick={() => onStartEdit(rule.id)}
                    >
                      Edit
                    </Button>
                    <Button
                      variant="secondary"
                      aria-label={`Delete scope rule ${rule.pattern}`}
                      onClick={() => onRequestDelete(rule)}
                    >
                      Delete
                    </Button>
                  </div>
                </div>
              )}
            </li>
          ))}
        </ul>
      )}

      {query.data && query.data.count > 0 && (
        <nav
          aria-label="Scope entries pagination"
          className="mt-4 flex flex-wrap items-center justify-between gap-3 text-sm text-slate-600"
        >
          <span>
            Page {page} · {query.data.count} scope{" "}
            {query.data.count === 1 ? "entry" : "entries"}
          </span>
          <div className="flex items-center gap-2">
            <Button
              variant="secondary"
              onClick={previousPage}
              disabled={!query.data.previous}
            >
              Previous
            </Button>
            <Button
              variant="secondary"
              onClick={nextPage}
              disabled={!query.data.next}
            >
              Next
            </Button>
          </div>
        </nav>
      )}
    </>
  );
}
