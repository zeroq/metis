import { useState, type FormEvent } from "react";
import { Link } from "react-router-dom";

import type { EngagementStatus } from "../types/api";
import { getErrorMessage } from "../lib/errors";
import { Button } from "./ui/Button";
import { buttonClassName } from "./ui/buttonStyles";
import { InlineAlert } from "./ui/StatePanels";

export interface EngagementFormValues {
  slug: string;
  name: string;
  description: string;
  status: EngagementStatus;
  allowedTools: string[];
  requireIsolation: boolean;
  requireScopeExpansionApproval: boolean;
  requireIntrusiveActionApproval: boolean;
  requireReportReleaseApproval: boolean;
}

interface EngagementFormProps {
  mode: "create" | "edit";
  initialValues?: Partial<EngagementFormValues>;
  isSubmitting: boolean;
  onSubmit: (values: EngagementFormValues) => Promise<void>;
  cancelTo: string;
}

const statusOptions: EngagementStatus[] = [
  "DRAFT",
  "ACTIVE",
  "PAUSED",
  "COMPLETED",
  "ARCHIVED",
];

function parseTools(value: string): string[] {
  return value
    .split(",")
    .map((tool) => tool.trim())
    .filter(Boolean);
}

export function EngagementForm({
  mode,
  initialValues,
  isSubmitting,
  onSubmit,
  cancelTo,
}: EngagementFormProps) {
  const [slug, setSlug] = useState(initialValues?.slug ?? "");
  const [name, setName] = useState(initialValues?.name ?? "");
  const [description, setDescription] = useState(
    initialValues?.description ?? "",
  );
  const [status, setStatus] = useState<EngagementStatus>(
    initialValues?.status ?? "DRAFT",
  );
  const [allowedTools, setAllowedTools] = useState(
    (initialValues?.allowedTools ?? []).join(", "),
  );
  const [requireIsolation, setRequireIsolation] = useState(
    initialValues?.requireIsolation ?? false,
  );
  const [requireScopeExpansionApproval, setRequireScopeExpansionApproval] =
    useState(initialValues?.requireScopeExpansionApproval ?? true);
  const [requireIntrusiveActionApproval, setRequireIntrusiveActionApproval] =
    useState(initialValues?.requireIntrusiveActionApproval ?? true);
  const [requireReportReleaseApproval, setRequireReportReleaseApproval] =
    useState(initialValues?.requireReportReleaseApproval ?? false);
  const [error, setError] = useState<string | null>(null);

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError(null);
    const trimmedSlug = slug.trim();
    const trimmedName = name.trim();
    if (!trimmedSlug || !trimmedName) {
      setError("Slug and name are required.");
      return;
    }
    try {
      await onSubmit({
        slug: trimmedSlug,
        name: trimmedName,
        description: description.trim(),
        status,
        allowedTools: parseTools(allowedTools),
        requireIsolation,
        requireScopeExpansionApproval,
        requireIntrusiveActionApproval,
        requireReportReleaseApproval,
      });
    } catch (submitError) {
      setError(getErrorMessage(submitError));
    }
  }

  return (
    <form
      onSubmit={(event) => void handleSubmit(event)}
      className="max-w-2xl space-y-5 rounded-lg border border-slate-200 bg-white p-6 shadow-sm"
    >
      {error && <InlineAlert message={error} />}

      <div>
        <label
          htmlFor="engagement-slug"
          className="block text-sm font-medium text-slate-900"
        >
          Slug
        </label>
        <input
          id="engagement-slug"
          name="slug"
          type="text"
          required
          readOnly={mode === "edit"}
          value={slug}
          onChange={(event) => setSlug(event.target.value)}
          pattern="[A-Za-z0-9_-]+"
          aria-describedby="engagement-slug-help"
          className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 text-sm read-only:bg-slate-100"
        />
        <p id="engagement-slug-help" className="mt-1 text-xs text-slate-500">
          {mode === "edit"
            ? "The slug is a stable identifier and cannot be changed."
            : "Lowercase letters, numbers, hyphens, and underscores; used for API paths and Git documents."}
        </p>
      </div>

      <div>
        <label
          htmlFor="engagement-name"
          className="block text-sm font-medium text-slate-900"
        >
          Name
        </label>
        <input
          id="engagement-name"
          name="name"
          type="text"
          required
          value={name}
          onChange={(event) => setName(event.target.value)}
          className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
        />
      </div>

      <div>
        <label
          htmlFor="engagement-description"
          className="block text-sm font-medium text-slate-900"
        >
          Description
        </label>
        <textarea
          id="engagement-description"
          name="description"
          rows={3}
          value={description}
          onChange={(event) => setDescription(event.target.value)}
          className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
        />
      </div>

      <div className="grid gap-5 sm:grid-cols-2">
        <div>
          <label
            htmlFor="engagement-status"
            className="block text-sm font-medium text-slate-900"
          >
            Status
          </label>
          <select
            id="engagement-status"
            name="status"
            value={status}
            onChange={(event) =>
              setStatus(event.target.value as EngagementStatus)
            }
            className="mt-1 block w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm"
          >
            {statusOptions.map((option) => (
              <option key={option} value={option}>
                {option}
              </option>
            ))}
          </select>
        </div>

        <div>
          <label
            htmlFor="engagement-allowed-tools"
            className="block text-sm font-medium text-slate-900"
          >
            Allowed tools
          </label>
          <input
            id="engagement-allowed-tools"
            name="allowed_tools"
            type="text"
            value={allowedTools}
            onChange={(event) => setAllowedTools(event.target.value)}
            placeholder="httpx, mcp.fetch"
            aria-describedby="engagement-allowed-tools-help"
            className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
          />
          <p
            id="engagement-allowed-tools-help"
            className="mt-1 text-xs text-slate-500"
          >
            Comma-separated tool IDs from the versioned catalog.
          </p>
        </div>
      </div>

      <div className="flex items-start gap-3">
        <input
          id="engagement-require-isolation"
          name="require_isolation"
          type="checkbox"
          checked={requireIsolation}
          onChange={(event) => setRequireIsolation(event.target.checked)}
          aria-describedby="engagement-require-isolation-help"
          className="mt-1 h-4 w-4 rounded border-slate-300"
        />
        <div>
          <label
            htmlFor="engagement-require-isolation"
            className="text-sm font-medium text-slate-900"
          >
            Require isolated (Docker) execution
          </label>
          <p
            id="engagement-require-isolation-help"
            className="text-xs text-slate-500"
          >
            Tools that do not declare Docker isolation will be blocked by the
            backend execution policy.
          </p>
        </div>
      </div>

      <fieldset className="space-y-3 rounded-md border border-slate-200 p-4">
        <legend className="text-sm font-medium text-slate-900">
          Autonomy gates
        </legend>
        <p className="text-xs text-slate-500">
          The workflow runs autonomously by default; only configured gates pause
          the affected branch for a human decision.
        </p>
        <div className="flex items-start gap-3">
          <input
            id="engagement-scope-gate"
            type="checkbox"
            checked={requireScopeExpansionApproval}
            onChange={(event) =>
              setRequireScopeExpansionApproval(event.target.checked)
            }
            className="mt-1 h-4 w-4 rounded border-slate-300"
          />
          <label htmlFor="engagement-scope-gate" className="text-sm text-slate-700">
            Require approval before expanding engagement scope from discoveries
          </label>
        </div>
        <div className="flex items-start gap-3">
          <input
            id="engagement-intrusive-gate"
            type="checkbox"
            checked={requireIntrusiveActionApproval}
            onChange={(event) =>
              setRequireIntrusiveActionApproval(event.target.checked)
            }
            className="mt-1 h-4 w-4 rounded border-slate-300"
          />
          <label
            htmlFor="engagement-intrusive-gate"
            className="text-sm text-slate-700"
          >
            Require approval for policy-designated intrusive actions
          </label>
        </div>
        <div className="flex items-start gap-3">
          <input
            id="engagement-report-gate"
            type="checkbox"
            checked={requireReportReleaseApproval}
            onChange={(event) =>
              setRequireReportReleaseApproval(event.target.checked)
            }
            className="mt-1 h-4 w-4 rounded border-slate-300"
          />
          <label
            htmlFor="engagement-report-gate"
            className="text-sm text-slate-700"
          >
            Require human sign-off before report export/release
          </label>
        </div>
      </fieldset>

      <div className="flex items-center gap-3 pt-2">
        <Button type="submit" disabled={isSubmitting}>
          {isSubmitting
            ? "Saving…"
            : mode === "create"
              ? "Create engagement"
              : "Save changes"}
        </Button>
        <Link to={cancelTo} className={buttonClassName("secondary")}>
          Cancel
        </Link>
      </div>
    </form>
  );
}
