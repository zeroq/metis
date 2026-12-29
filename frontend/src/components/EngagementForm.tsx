import { useState, type FormEvent } from "react";
import { Link } from "react-router-dom";

import type { BlackoutWindow, EngagementStatus } from "../types/api";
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
  maxRequestsPerSecond: number;
  maxRequestsPerMinute: number;
  minTargetIntervalMs: number;
  maxConcurrentToolCalls: number;
  maxConcurrentAgentRuns: number;
  blackoutWindows: BlackoutWindow[];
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
  const [maxRequestsPerSecond, setMaxRequestsPerSecond] = useState(
    String(initialValues?.maxRequestsPerSecond ?? 0),
  );
  const [maxRequestsPerMinute, setMaxRequestsPerMinute] = useState(
    String(initialValues?.maxRequestsPerMinute ?? 0),
  );
  const [minTargetIntervalMs, setMinTargetIntervalMs] = useState(
    String(initialValues?.minTargetIntervalMs ?? 0),
  );
  const [maxConcurrentToolCalls, setMaxConcurrentToolCalls] = useState(
    String(initialValues?.maxConcurrentToolCalls ?? 0),
  );
  const [maxConcurrentAgentRuns, setMaxConcurrentAgentRuns] = useState(
    String(initialValues?.maxConcurrentAgentRuns ?? 0),
  );
  const [blackoutWindows, setBlackoutWindows] = useState(
    JSON.stringify(initialValues?.blackoutWindows ?? [], null, 2),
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
    const numericFields: Array<[string, string]> = [
      ["Max requests per second", maxRequestsPerSecond],
      ["Max requests per minute", maxRequestsPerMinute],
      ["Minimum target interval (ms)", minTargetIntervalMs],
      ["Max concurrent tool calls", maxConcurrentToolCalls],
      ["Max concurrent agent runs", maxConcurrentAgentRuns],
    ];
    const parsedNumbers: number[] = [];
    for (const [label, raw] of numericFields) {
      const value = Number(raw.trim() || "0");
      if (!Number.isInteger(value) || value < 0) {
        setError(`${label} must be a non-negative integer.`);
        return;
      }
      parsedNumbers.push(value);
    }
    let parsedWindows: BlackoutWindow[];
    try {
      const candidate: unknown = JSON.parse(blackoutWindows.trim() || "[]");
      if (!Array.isArray(candidate)) {
        throw new Error("Blackout windows must be a JSON array.");
      }
      parsedWindows = candidate as BlackoutWindow[];
    } catch (parseError) {
      setError(
        parseError instanceof Error
          ? `Invalid blackout windows: ${parseError.message}`
          : "Invalid blackout windows JSON.",
      );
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
        maxRequestsPerSecond: parsedNumbers[0],
        maxRequestsPerMinute: parsedNumbers[1],
        minTargetIntervalMs: parsedNumbers[2],
        maxConcurrentToolCalls: parsedNumbers[3],
        maxConcurrentAgentRuns: parsedNumbers[4],
        blackoutWindows: parsedWindows,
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

      <fieldset className="space-y-4 rounded-md border border-slate-200 p-4">
        <legend className="text-sm font-medium text-slate-900">
          Per-target safety limits
        </legend>
        <p className="text-xs text-slate-500">
          Zero disables a limit. Limits are enforced centrally in the runtime
          tool executor and task-claim path; model output cannot override them.
        </p>
        <div className="grid gap-4 sm:grid-cols-2">
          <div>
            <label
              htmlFor="engagement-max-rps"
              className="block text-xs font-medium text-slate-700"
            >
              Max requests per second per target
            </label>
            <input
              id="engagement-max-rps"
              name="max_requests_per_second_per_target"
              type="number"
              min={0}
              value={maxRequestsPerSecond}
              onChange={(event) =>
                setMaxRequestsPerSecond(event.target.value)
              }
              className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
            />
          </div>
          <div>
            <label
              htmlFor="engagement-max-rpm"
              className="block text-xs font-medium text-slate-700"
            >
              Max requests per minute per target
            </label>
            <input
              id="engagement-max-rpm"
              name="max_requests_per_minute_per_target"
              type="number"
              min={0}
              value={maxRequestsPerMinute}
              onChange={(event) =>
                setMaxRequestsPerMinute(event.target.value)
              }
              className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
            />
          </div>
          <div>
            <label
              htmlFor="engagement-min-interval"
              className="block text-xs font-medium text-slate-700"
            >
              Minimum interval per target (ms)
            </label>
            <input
              id="engagement-min-interval"
              name="min_target_interval_ms"
              type="number"
              min={0}
              value={minTargetIntervalMs}
              onChange={(event) =>
                setMinTargetIntervalMs(event.target.value)
              }
              className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
            />
          </div>
          <div>
            <label
              htmlFor="engagement-max-tool-concurrency"
              className="block text-xs font-medium text-slate-700"
            >
              Max concurrent tool calls per target
            </label>
            <input
              id="engagement-max-tool-concurrency"
              name="max_concurrent_tool_calls_per_target"
              type="number"
              min={0}
              value={maxConcurrentToolCalls}
              onChange={(event) =>
                setMaxConcurrentToolCalls(event.target.value)
              }
              className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
            />
          </div>
          <div>
            <label
              htmlFor="engagement-max-agent-concurrency"
              className="block text-xs font-medium text-slate-700"
            >
              Max concurrent agent runs per target
            </label>
            <input
              id="engagement-max-agent-concurrency"
              name="max_concurrent_agent_runs_per_target"
              type="number"
              min={0}
              value={maxConcurrentAgentRuns}
              onChange={(event) =>
                setMaxConcurrentAgentRuns(event.target.value)
              }
              className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
            />
          </div>
        </div>
        <div>
          <label
            htmlFor="engagement-blackout-windows"
            className="block text-xs font-medium text-slate-700"
          >
            Blackout windows (JSON)
          </label>
          <textarea
            id="engagement-blackout-windows"
            name="blackout_windows"
            rows={4}
            value={blackoutWindows}
            onChange={(event) => setBlackoutWindows(event.target.value)}
            aria-describedby="engagement-blackout-windows-help"
            className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 font-mono text-xs"
          />
          <p
            id="engagement-blackout-windows-help"
            className="mt-1 text-xs text-slate-500"
          >
            Optional list of {"{"}start: &quot;HH:MM&quot;, end: &quot;HH:MM&quot;,
            timezone: &quot;IANA&quot;, days: [&quot;MON&quot;]{"}"} entries.
          </p>
        </div>
      </fieldset>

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
