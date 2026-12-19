import { useState, type FormEvent } from "react";

import { getErrorMessage } from "../lib/errors";
import type { RuleType, ScopeRuleInput, TargetKind } from "../types/api";
import { Button } from "./ui/Button";
import { InlineAlert } from "./ui/StatePanels";

interface ScopeRuleFormProps {
  initialValues?: Partial<ScopeRuleInput>;
  isSubmitting: boolean;
  submitLabel?: string;
  onSubmit: (input: ScopeRuleInput) => Promise<void>;
  onCancel: () => void;
}

const ruleTypes: RuleType[] = ["ALLOW", "EXCLUDE"];
const targetKinds: TargetKind[] = ["DOMAIN", "CIDR", "URL_PREFIX"];

export function ScopeRuleForm({
  initialValues,
  isSubmitting,
  submitLabel = "Save scope rule",
  onSubmit,
  onCancel,
}: ScopeRuleFormProps) {
  const [ruleType, setRuleType] = useState<RuleType>(
    initialValues?.rule_type ?? "ALLOW",
  );
  const [targetKind, setTargetKind] = useState<TargetKind>(
    initialValues?.target_kind ?? "DOMAIN",
  );
  const [pattern, setPattern] = useState(initialValues?.pattern ?? "");
  const [notes, setNotes] = useState(initialValues?.notes ?? "");
  const [error, setError] = useState<string | null>(null);

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError(null);
    const trimmedPattern = pattern.trim();
    if (!trimmedPattern) {
      setError("Pattern is required.");
      return;
    }
    try {
      await onSubmit({
        rule_type: ruleType,
        target_kind: targetKind,
        pattern: trimmedPattern,
        notes: notes.trim(),
      });
    } catch (submitError) {
      setError(getErrorMessage(submitError));
    }
  }

  return (
    <form
      onSubmit={(event) => void handleSubmit(event)}
      className="space-y-4 rounded-md border border-slate-200 bg-slate-50 p-4"
    >
      {error && <InlineAlert message={error} />}
      <div className="grid gap-4 sm:grid-cols-2">
        <div>
          <label
            htmlFor="scope-rule-type"
            className="block text-sm font-medium text-slate-900"
          >
            Rule type
          </label>
          <select
            id="scope-rule-type"
            value={ruleType}
            onChange={(event) => setRuleType(event.target.value as RuleType)}
            className="mt-1 block w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm"
          >
            {ruleTypes.map((option) => (
              <option key={option} value={option}>
                {option}
              </option>
            ))}
          </select>
        </div>
        <div>
          <label
            htmlFor="scope-target-kind"
            className="block text-sm font-medium text-slate-900"
          >
            Target kind
          </label>
          <select
            id="scope-target-kind"
            value={targetKind}
            onChange={(event) =>
              setTargetKind(event.target.value as TargetKind)
            }
            className="mt-1 block w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm"
          >
            {targetKinds.map((option) => (
              <option key={option} value={option}>
                {option}
              </option>
            ))}
          </select>
        </div>
      </div>

      <div>
        <label
          htmlFor="scope-pattern"
          className="block text-sm font-medium text-slate-900"
        >
          Pattern
        </label>
        <input
          id="scope-pattern"
          type="text"
          required
          value={pattern}
          onChange={(event) => setPattern(event.target.value)}
          placeholder={
            targetKind === "DOMAIN"
              ? "app.example.local or *.example.local"
              : targetKind === "CIDR"
                ? "10.0.0.0/24"
                : "https://app.example.local/path"
          }
          aria-describedby="scope-pattern-help"
          className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 font-mono text-sm"
        />
        <p id="scope-pattern-help" className="mt-1 text-xs text-slate-500">
          Use a domain/wildcard, strict CIDR, or http(s) URL prefix with no
          whitespace or control characters.
        </p>
      </div>

      <div>
        <label
          htmlFor="scope-notes"
          className="block text-sm font-medium text-slate-900"
        >
          Notes
        </label>
        <input
          id="scope-notes"
          type="text"
          value={notes}
          onChange={(event) => setNotes(event.target.value)}
          className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
        />
      </div>

      <div className="flex items-center gap-3">
        <Button type="submit" disabled={isSubmitting}>
          {isSubmitting ? "Saving…" : submitLabel}
        </Button>
        <Button variant="secondary" onClick={onCancel} disabled={isSubmitting}>
          Cancel
        </Button>
      </div>
    </form>
  );
}
