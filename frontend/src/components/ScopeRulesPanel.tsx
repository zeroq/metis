import { useState } from "react";

import {
  useCreateScopeRule,
  useDeleteScopeRule,
  useScopeRules,
  useUpdateScopeRule,
} from "../hooks/useMetisQueries";
import { getErrorMessage } from "../lib/errors";
import { formatDateTime } from "../lib/format";
import type { ScopeRule, ScopeRuleInput } from "../types/api";
import { ConfirmDialog } from "./ConfirmDialog";
import { ScopeRuleForm } from "./ScopeRuleForm";
import { Button } from "./ui/Button";
import { Card } from "./ui/Card";
import {
  EmptyState,
  ErrorState,
  InlineAlert,
  LoadingState,
} from "./ui/StatePanels";
import { StatusBadge } from "./ui/StatusBadge";

interface ScopeRulesPanelProps {
  slug: string;
}

export function ScopeRulesPanel({ slug }: ScopeRulesPanelProps) {
  const query = useScopeRules(slug);
  const createRule = useCreateScopeRule(slug);
  const updateRule = useUpdateScopeRule(slug);
  const deleteRule = useDeleteScopeRule(slug);

  const [showAddForm, setShowAddForm] = useState(false);
  const [editingRuleId, setEditingRuleId] = useState<string | null>(null);
  const [ruleToDelete, setRuleToDelete] = useState<ScopeRule | null>(null);
  const [mutationError, setMutationError] = useState<string | null>(null);

  async function handleCreate(input: ScopeRuleInput) {
    await createRule.mutateAsync(input);
    setShowAddForm(false);
  }

  async function handleUpdate(ruleId: string, input: ScopeRuleInput) {
    await updateRule.mutateAsync({ ruleId, input });
    setEditingRuleId(null);
  }

  async function handleConfirmDelete() {
    if (!ruleToDelete) {
      return;
    }
    setMutationError(null);
    try {
      await deleteRule.mutateAsync(ruleToDelete.id);
      setRuleToDelete(null);
    } catch (error) {
      setRuleToDelete(null);
      setMutationError(getErrorMessage(error));
    }
  }

  const addButton = (
    <Button
      variant="secondary"
      onClick={() => {
        setMutationError(null);
        setShowAddForm((visible) => !visible);
      }}
    >
      {showAddForm ? "Close form" : "Add scope rule"}
    </Button>
  );

  return (
    <Card
      title="Scope rules"
      description="Explicit allowed and excluded assessment targets. Scope defaults to deny."
      actions={addButton}
    >
      {mutationError && (
        <div className="mb-4">
          <InlineAlert message={mutationError} />
        </div>
      )}

      {showAddForm && (
        <div className="mb-4">
          <h3 className="mb-2 text-sm font-semibold text-slate-900">
            Add scope rule
          </h3>
          <ScopeRuleForm
            isSubmitting={createRule.isPending}
            submitLabel="Add rule"
            onSubmit={handleCreate}
            onCancel={() => setShowAddForm(false)}
          />
        </div>
      )}

      {query.isLoading && <LoadingState label="Loading scope rules…" />}
      {query.isError && (
        <ErrorState
          title="Could not load scope rules"
          message={getErrorMessage(query.error)}
          onRetry={() => void query.refetch()}
        />
      )}
      {query.data && query.data.results.length === 0 && (
        <EmptyState
          title="No scope rules defined"
          description="Scope defaults to deny until allowed targets are added."
          action={
            !showAddForm ? (
              <Button onClick={() => setShowAddForm(true)}>
                Add first scope rule
              </Button>
            ) : undefined
          }
        />
      )}
      {query.data && query.data.results.length > 0 && (
        <ul className="space-y-3" aria-label="Scope rules">
          {query.data.results.map((rule) => (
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
                  isSubmitting={updateRule.isPending}
                  onSubmit={(input) => handleUpdate(rule.id, input)}
                  onCancel={() => setEditingRuleId(null)}
                />
              ) : (
                <>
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
                        onClick={() => {
                          setMutationError(null);
                          setEditingRuleId(rule.id);
                        }}
                      >
                        Edit
                      </Button>
                      <Button
                        variant="secondary"
                        aria-label={`Delete scope rule ${rule.pattern}`}
                        onClick={() => {
                          setMutationError(null);
                          setRuleToDelete(rule);
                        }}
                      >
                        Delete
                      </Button>
                    </div>
                  </div>
                </>
              )}
            </li>
          ))}
        </ul>
      )}

      <ConfirmDialog
        open={ruleToDelete !== null}
        title="Delete scope rule"
        description={
          ruleToDelete
            ? `Delete the ${ruleToDelete.rule_type} rule for ${ruleToDelete.target_kind} "${ruleToDelete.pattern}"? The change is committed to Git and recorded in the audit trail.`
            : undefined
        }
        confirmLabel="Delete rule"
        isPending={deleteRule.isPending}
        onConfirm={() => void handleConfirmDelete()}
        onCancel={() => setRuleToDelete(null)}
      />
    </Card>
  );
}
