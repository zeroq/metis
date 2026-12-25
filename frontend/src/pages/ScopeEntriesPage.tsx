import { useState } from "react";
import { Link, useParams } from "react-router-dom";

import {
  useCreateScopeRule,
  useDeleteScopeRule,
  useUpdateScopeRule,
} from "../hooks/useMetisQueries";
import { getErrorMessage } from "../lib/errors";
import type { ScopeRule, ScopeRuleInput } from "../types/api";
import { ConfirmDialog } from "../components/ConfirmDialog";
import { ScopeEntriesList } from "../components/ScopeEntriesList";
import { ScopeRuleForm } from "../components/ScopeRuleForm";
import { Button } from "../components/ui/Button";
import { Card } from "../components/ui/Card";
import { InlineAlert } from "../components/ui/StatePanels";
import { PageHeader } from "../components/ui/StatusBadge";

export function ScopeEntriesPage() {
  const { slug = "" } = useParams<{ slug: string }>();
  const createRule = useCreateScopeRule(slug);
  const updateRule = useUpdateScopeRule(slug);
  const deleteRule = useDeleteScopeRule(slug);

  const [page, setPage] = useState(1);
  const [showAddForm, setShowAddForm] = useState(false);
  const [editingRuleId, setEditingRuleId] = useState<string | null>(null);
  const [ruleToDelete, setRuleToDelete] = useState<ScopeRule | null>(null);
  const [mutationError, setMutationError] = useState<string | null>(null);

  async function handleCreate(input: ScopeRuleInput) {
    await createRule.mutateAsync(input);
    setShowAddForm(false);
    setPage(1);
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

  return (
    <>
      <PageHeader
        title="Scope entries"
        description="Individual in-scope and excluded targets, paginated for large ranges such as /24 networks."
        actions={
          <Button
            variant="secondary"
            onClick={() => {
              setMutationError(null);
              setShowAddForm((visible) => !visible);
            }}
          >
            {showAddForm ? "Close form" : "Add scope rule"}
          </Button>
        }
      />
      <p className="mb-4 text-sm">
        <Link
          to={`/engagements/${encodeURIComponent(slug)}`}
          className="text-sky-700 hover:underline"
        >
          ← Back to engagement
        </Link>
      </p>

      {mutationError && (
        <div className="mb-4">
          <InlineAlert message={mutationError} />
        </div>
      )}

      <Card
        title="Scope rules"
        description="Explicit allowed and excluded assessment targets. Scope defaults to deny."
      >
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

        <ScopeEntriesList
          slug={slug}
          page={page}
          editingRuleId={editingRuleId}
          updatePending={updateRule.isPending}
          onPageChange={setPage}
          onStartEdit={(ruleId) => {
            setMutationError(null);
            setEditingRuleId(ruleId);
          }}
          onCancelEdit={() => setEditingRuleId(null)}
          onUpdate={handleUpdate}
          onRequestDelete={(rule) => {
            setMutationError(null);
            setRuleToDelete(rule);
          }}
        />
      </Card>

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
    </>
  );
}
