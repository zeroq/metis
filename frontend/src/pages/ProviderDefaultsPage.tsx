import { useState } from "react";
import type { FormEvent } from "react";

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
  useProviderDefaults,
  useUpdateProviderDefaults,
} from "../hooks/useMetisQueries";
import { getErrorMessage } from "../lib/errors";
import { formatDateTime } from "../lib/format";
import type {
  ProviderDefaultsSnapshot,
  ProviderDefaultsUpdateInput,
} from "../types/api";

function providerOptions(snapshot: ProviderDefaultsSnapshot): string[] {
  const options = new Set<string>();
  for (const item of snapshot.credentials) {
    if (item.provider) options.add(item.provider);
  }
  for (const fallback of ["openai_compatible", "openrouter"]) {
    options.add(fallback);
  }
  if (snapshot.configured.default_provider) {
    options.add(snapshot.configured.default_provider);
  }
  return Array.from(options).sort();
}

function GlobalDefaultsForm({
  snapshot,
}: {
  snapshot: ProviderDefaultsSnapshot;
}) {
  const updateDefaults = useUpdateProviderDefaults();
  const [provider, setProvider] = useState(
    snapshot.configured.default_provider || "",
  );
  const [model, setModel] = useState(snapshot.configured.default_model || "");
  const [rationale, setRationale] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [status, setStatus] = useState<string | null>(null);

  const options = providerOptions(snapshot);

  async function submit(input: ProviderDefaultsUpdateInput, message: string) {
    setError(null);
    setStatus(null);
    try {
      const result = await updateDefaults.mutateAsync(input);
      setProvider(result.configured.default_provider || "");
      setModel(result.configured.default_model || "");
      setRationale("");
      setStatus(
        result.changed === false ? "No changes were needed." : message,
      );
    } catch (submitError) {
      setError(getErrorMessage(submitError));
    }
  }

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    await submit(
      {
        default_provider: provider.trim(),
        default_model: model.trim(),
        rationale,
      },
      "Global defaults saved.",
    );
  }

  async function handleClear() {
    await submit(
      {
        default_provider: "",
        default_model: "",
        rationale,
      },
      "Global default override cleared. Environment fallback is now effective.",
    );
  }

  if (!snapshot.can_manage) {
    return (
      <div className="space-y-3">
        <p className="text-sm text-slate-600">
          Read-only view. Only authorized staff/operators can change
          platform-wide model defaults.
        </p>
        {snapshot.configured.configured ? (
          <p className="rounded-md bg-slate-50 p-3 text-sm text-slate-800">
            Configured override:{" "}
            <span className="font-mono">
              {snapshot.configured.default_provider} /{" "}
              {snapshot.configured.default_model}
            </span>
          </p>
        ) : (
          <EmptyState
            title="No UI global default configured"
            description="Tasks use engagement policy or the environment fallback until an authorized operator configures a global default."
          />
        )}
      </div>
    );
  }

  return (
    <form className="space-y-4" onSubmit={(event) => void handleSubmit(event)}>
      {!snapshot.configured.valid && snapshot.configured.validation_error && (
        <InlineAlert
          message={`Stored global default is invalid and ignored: ${snapshot.configured.validation_error}`}
        />
      )}
      {snapshot.configured.valid && !snapshot.configured.configured && (
        <EmptyState
          title="No UI global default configured"
          description="Tasks currently use engagement policy or the environment fallback. Set a provider and model below to override the environment default."
        />
      )}
      {error && <InlineAlert message={error} />}
      {status && (
        <p
          role="status"
          aria-live="polite"
          className="text-sm text-emerald-700"
        >
          {status}
        </p>
      )}
      <p className="text-sm text-slate-600">
        Set the platform-wide default provider and model used when a task,
        engagement policy, or explicit route does not select one. Changes are
        audited and apply to newly scheduled or queued work without a runtime
        restart. Running runs are not altered. Secrets are never stored here.
      </p>
      <div className="grid gap-4 sm:grid-cols-2">
        <div>
          <label
            htmlFor="global-default-provider"
            className="mb-1 block text-sm font-medium text-slate-700"
          >
            Default provider
          </label>
          <select
            id="global-default-provider"
            value={provider}
            onChange={(event) => setProvider(event.target.value)}
            className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
          >
            <option value="">Select provider…</option>
            {options.map((value) => (
              <option key={value} value={value}>
                {value}
              </option>
            ))}
          </select>
        </div>
        <div>
          <label
            htmlFor="global-default-model"
            className="mb-1 block text-sm font-medium text-slate-700"
          >
            Default model
          </label>
          <input
            id="global-default-model"
            value={model}
            onChange={(event) => setModel(event.target.value)}
            placeholder="provider/model-id"
            className="w-full rounded-md border border-slate-300 px-3 py-2 font-mono text-sm"
          />
        </div>
      </div>
      <div>
        <label
          htmlFor="global-default-rationale"
          className="mb-1 block text-sm font-medium text-slate-700"
        >
          Change rationale
        </label>
        <input
          id="global-default-rationale"
          value={rationale}
          onChange={(event) => setRationale(event.target.value)}
          placeholder="Why is this default changing?"
          className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
        />
      </div>
      <div className="flex flex-wrap gap-2">
        <Button type="submit" disabled={updateDefaults.isPending}>
          {updateDefaults.isPending
            ? "Saving global defaults…"
            : "Save global defaults"}
        </Button>
        <Button
          variant="secondary"
          disabled={updateDefaults.isPending || !snapshot.configured.configured}
          onClick={() => void handleClear()}
        >
          Clear to environment fallback
        </Button>
      </div>
    </form>
  );
}

function EffectiveDefaultsCard({
  snapshot,
}: {
  snapshot: ProviderDefaultsSnapshot;
}) {
  return (
    <Card
      title="Effective global default"
      description="Read-only view after applying platform precedence."
    >
      <dl className="grid gap-4 sm:grid-cols-3">
        <div>
          <dt className="text-xs font-semibold uppercase tracking-wide text-slate-500">
            Provider
          </dt>
          <dd className="mt-1 break-all font-mono text-sm text-slate-900">
            {snapshot.effective.default_provider || "—"}
          </dd>
        </div>
        <div>
          <dt className="text-xs font-semibold uppercase tracking-wide text-slate-500">
            Model
          </dt>
          <dd className="mt-1 break-all font-mono text-sm text-slate-900">
            {snapshot.effective.default_model || "—"}
          </dd>
        </div>
        <div>
          <dt className="text-xs font-semibold uppercase tracking-wide text-slate-500">
            Source
          </dt>
          <dd className="mt-1">
            <StatusBadge value={snapshot.effective.source_label} tone="info" />
          </dd>
        </div>
      </dl>
      <p className="mt-4 text-xs text-slate-500">
        Environment fallback: {snapshot.environment.default_provider || "—"} /{" "}
        {snapshot.environment.default_model || "—"}
        {snapshot.configured.updated_by
          ? ` · UI override last updated by ${snapshot.configured.updated_by}`
          : ""}
        {snapshot.configured.updated_at
          ? ` at ${formatDateTime(snapshot.configured.updated_at)}`
          : ""}
      </p>
      {snapshot.precedence.length > 0 && (
        <div className="mt-4">
          <h3 className="text-xs font-semibold uppercase tracking-wide text-slate-500">
            Precedence (highest first)
          </h3>
          <ol className="mt-2 list-decimal space-y-1 pl-5 text-xs text-slate-600">
            {snapshot.precedence.map((item) => (
              <li key={item}>{item}</li>
            ))}
          </ol>
        </div>
      )}
    </Card>
  );
}

function CredentialAvailabilityCard({
  snapshot,
}: {
  snapshot: ProviderDefaultsSnapshot;
}) {
  return (
    <Card
      title="Provider credential availability"
      description="Availability is checked by reference only. Secret values are never stored or returned."
    >
      {snapshot.credentials.length === 0 ? (
        <EmptyState
          title="No provider credential status available"
          description="No supported providers were reported by the backend."
        />
      ) : (
        <ul
          aria-label="Provider credential availability"
          className="divide-y divide-slate-100"
        >
          {snapshot.credentials.map((item) => (
            <li
              key={item.provider}
              className="flex flex-wrap items-center justify-between gap-2 py-3 text-sm"
            >
              <div>
                <p className="font-medium text-slate-900">{item.provider}</p>
                <p className="font-mono text-xs text-slate-500">
                  {item.key_name}
                </p>
              </div>
              <StatusBadge
                value={item.status}
                tone={item.configured ? "success" : "danger"}
              />
            </li>
          ))}
        </ul>
      )}
    </Card>
  );
}

function RecentChangesCard({ snapshot }: { snapshot: ProviderDefaultsSnapshot }) {
  return (
    <Card
      title="Recent global default changes"
      description="Audit trail of operator changes, including actor, before/after values, timestamp, and rationale."
    >
      {snapshot.recent_changes.length === 0 ? (
        <EmptyState
          title="No global default changes recorded yet"
          description="Saving or clearing the global default will create an audit record here."
        />
      ) : (
        <ul aria-label="Recent global default changes" className="space-y-3 text-sm">
          {snapshot.recent_changes.map((change) => (
            <li key={change.id} className="rounded-md border border-slate-200 p-3">
              <div className="flex flex-wrap items-center gap-2">
                <StatusBadge
                  value={change.action}
                  tone={change.action === "CLEARED" ? "warning" : "info"}
                />
                <span className="font-mono text-xs text-slate-700">
                  {change.previous_provider || "—"} /{" "}
                  {change.previous_model || "—"} →{" "}
                  {change.new_provider || "—"} / {change.new_model || "—"}
                </span>
              </div>
              <p className="mt-1 text-xs text-slate-500">
                by {change.actor || change.actor_name || "system"} ·{" "}
                {formatDateTime(change.created_at)}
              </p>
              {change.rationale && (
                <p className="mt-1 text-xs text-slate-600">
                  Rationale: {change.rationale}
                </p>
              )}
            </li>
          ))}
        </ul>
      )}
    </Card>
  );
}

export function ProviderDefaultsPage() {
  const snapshotQuery = useProviderDefaults();

  return (
    <>
      <PageHeader
        title="Global model defaults"
        description="Configure the platform-wide default provider and model, review precedence and credential availability, and inspect the change audit trail."
      />
      {snapshotQuery.isLoading && (
        <LoadingState label="Loading global model defaults…" />
      )}
      {snapshotQuery.isError && (
        <ErrorState
          title="Could not load global model defaults"
          message={getErrorMessage(snapshotQuery.error)}
          onRetry={() => void snapshotQuery.refetch()}
        />
      )}
      {snapshotQuery.data && (
        <div className="space-y-6">
          <Card
            title="Global default provider & model"
            description="SQLite-backed platform default. Environment variables remain the fallback when no UI override is configured."
          >
            <GlobalDefaultsForm snapshot={snapshotQuery.data} />
          </Card>
          <div className="grid gap-6 lg:grid-cols-2">
            <EffectiveDefaultsCard snapshot={snapshotQuery.data} />
            <CredentialAvailabilityCard snapshot={snapshotQuery.data} />
          </div>
          <RecentChangesCard snapshot={snapshotQuery.data} />
        </div>
      )}
    </>
  );
}

export function EffectiveRoutingPanel({ slug }: { slug: string }) {
  const snapshotQuery = useProviderDefaults({ engagement: slug });
  const resolution = snapshotQuery.data?.resolution;

  return (
    <Card
      title="Effective routing for this engagement"
      description="Read-only resolution after task overrides, engagement model policy, explicit routes, UI defaults, and environment fallback."
    >
      {snapshotQuery.isLoading && (
        <LoadingState label="Loading effective routing…" />
      )}
      {snapshotQuery.isError && (
        <ErrorState
          title="Could not load effective routing"
          message={getErrorMessage(snapshotQuery.error)}
          onRetry={() => void snapshotQuery.refetch()}
        />
      )}
      {snapshotQuery.data &&
        (resolution && resolution.provider ? (
          <dl className="grid gap-4 sm:grid-cols-3">
            <div>
              <dt className="text-xs font-semibold uppercase tracking-wide text-slate-500">
                Provider
              </dt>
              <dd className="mt-1 break-all font-mono text-sm text-slate-900">
                {resolution.provider}
              </dd>
            </div>
            <div>
              <dt className="text-xs font-semibold uppercase tracking-wide text-slate-500">
                Model
              </dt>
              <dd className="mt-1 break-all font-mono text-sm text-slate-900">
                {resolution.model || "—"}
              </dd>
            </div>
            <div>
              <dt className="text-xs font-semibold uppercase tracking-wide text-slate-500">
                Source
              </dt>
              <dd className="mt-1">
                <StatusBadge value={resolution.source_label} tone="info" />
              </dd>
            </div>
          </dl>
        ) : (
          <EmptyState
            title="No route candidate available"
            description="No permitted provider route matches this engagement's model policy and current global defaults."
          />
        ))}
      {snapshotQuery.data && snapshotQuery.data.can_manage && (
        <p className="mt-4 text-xs text-slate-500">
          Change the platform-wide fallback from the Provider defaults settings
          page.
        </p>
      )}
    </Card>
  );
}
