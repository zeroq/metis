import { useState } from "react";
import type { FormEvent } from "react";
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
  useCreateProviderRoute,
  useCreateSecretCredential,
  useDeleteProviderRoute,
  useModelPolicy,
  useProviderHealth,
  useProviderRoutes,
  useRevokeSecretCredential,
  useRotateSecretCredential,
  useSecretAccessAudits,
  useSecretCredentials,
  useSession,
  useUpdateModelPolicy,
  useUpdateProviderRoute,
  useValidateSecretCredential,
} from "../hooks/useMetisQueries";
import { getErrorMessage } from "../lib/errors";
import { EffectiveRoutingPanel } from "./ProviderDefaultsPage";
import { formatDateTime } from "../lib/format";
import type {
  ModelPolicy,
  SecretBackend,
  SecretCredential,
} from "../types/api";

const PROVIDERS = [
  "openai_compatible",
  "openrouter",
  "anthropic",
  "google",
  "cohere",
  "together",
];

const SECRET_BACKENDS: Array<{ value: SecretBackend; label: string }> = [
  { value: "ENV", label: "Environment variables" },
  { value: "VAULT", label: "HashiCorp Vault" },
  { value: "AWS_SECRETS_MANAGER", label: "AWS Secrets Manager" },
  { value: "GCP_SECRET_MANAGER", label: "GCP Secret Manager" },
  { value: "AZURE_KEY_VAULT", label: "Azure Key Vault" },
];

function splitList(value: string): string[] {
  return value
    .split(/[\n,]+/)
    .map((item) => item.trim())
    .filter(Boolean);
}

function parseJsonObject(
  text: string,
  label: string,
): Record<string, unknown> {
  const trimmed = text.trim();
  if (!trimmed) return {};
  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    throw new Error(`${label} must be valid JSON.`);
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new Error(`${label} must be a JSON object.`);
  }
  return parsed as Record<string, unknown>;
}

function ModelPolicyEditor({ slug, initial }: { slug: string; initial: ModelPolicy }) {
  const updateModelPolicy = useUpdateModelPolicy(slug);
  const [policyText, setPolicyText] = useState(
    JSON.stringify(initial, null, 2),
  );
  const [rationale, setRationale] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError(null);
    setSaved(false);
    try {
      const parsed = parseJsonObject(policyText, "Model policy");
      await updateModelPolicy.mutateAsync({
        modelPolicy: parsed,
        rationale,
      });
      setRationale("");
      setSaved(true);
    } catch (submitError) {
      setError(getErrorMessage(submitError));
    }
  }

  return (
    <form className="space-y-3" onSubmit={(event) => void handleSubmit(event)}>
      <p className="text-sm text-slate-600">
        Configure default provider/model, allowed providers, agent-role routes,
        capability-tier routes, and ordered fallback routes. Changes are audited.
      </p>
      {error && <InlineAlert message={error} />}
      {saved && (
        <p role="status" className="text-sm text-emerald-700">
          Model policy saved.
        </p>
      )}
      <div>
        <label
          htmlFor="model-policy-json"
          className="mb-1 block text-sm font-medium text-slate-700"
        >
          Model policy JSON
        </label>
        <textarea
          id="model-policy-json"
          value={policyText}
          onChange={(event) => setPolicyText(event.target.value)}
          rows={12}
          className="w-full rounded-md border border-slate-300 px-3 py-2 font-mono text-xs"
        />
      </div>
      <div>
        <label
          htmlFor="model-policy-rationale"
          className="mb-1 block text-sm font-medium text-slate-700"
        >
          Policy rationale
        </label>
        <input
          id="model-policy-rationale"
          value={rationale}
          onChange={(event) => setRationale(event.target.value)}
          className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
        />
      </div>
      <Button type="submit" disabled={updateModelPolicy.isPending}>
        {updateModelPolicy.isPending ? "Saving policy…" : "Save model policy"}
      </Button>
    </form>
  );
}

function ModelPolicyPanel({ slug }: { slug: string }) {
  const policyQuery = useModelPolicy(slug);
  return (
    <Card
      title="Engagement model policy"
      description="Explicit provider routing and fallback policy for this engagement (#28)."
    >
      {policyQuery.isLoading && <LoadingState label="Loading model policy…" />}
      {policyQuery.isError && (
        <ErrorState
          title="Could not load model policy"
          message={getErrorMessage(policyQuery.error)}
          onRetry={() => void policyQuery.refetch()}
        />
      )}
      {policyQuery.data && (
        <ModelPolicyEditor
          slug={slug}
          initial={policyQuery.data.model_policy ?? {}}
        />
      )}
    </Card>
  );
}

function ProviderRoutesPanel() {
  const session = useSession();
  const routesQuery = useProviderRoutes();
  const healthQuery = useProviderHealth();
  const createRoute = useCreateProviderRoute();
  const updateRoute = useUpdateProviderRoute();
  const deleteRoute = useDeleteProviderRoute();

  const canManage = Boolean(
    session.data?.user?.is_staff || session.data?.user?.is_superuser,
  );
  const [name, setName] = useState("");
  const [agentRole, setAgentRole] = useState("");
  const [capabilityTier, setCapabilityTier] = useState("");
  const [provider, setProvider] = useState("openrouter");
  const [model, setModel] = useState("");
  const [priority, setPriority] = useState("100");
  const [capabilities, setCapabilities] = useState("tool_calling");
  const [error, setError] = useState<string | null>(null);

  async function handleCreate(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError(null);
    try {
      await createRoute.mutateAsync({
        name,
        agent_role: agentRole,
        capability_tier: capabilityTier,
        provider,
        model,
        priority: Number(priority) || 100,
        required_capabilities: splitList(capabilities),
      });
      setName("");
      setAgentRole("");
      setCapabilityTier("");
      setModel("");
    } catch (submitError) {
      setError(getErrorMessage(submitError));
    }
  }

  async function handleToggle(routeId: string, enabled: boolean) {
    setError(null);
    try {
      await updateRoute.mutateAsync({ routeId, input: { enabled: !enabled } });
    } catch (submitError) {
      setError(getErrorMessage(submitError));
    }
  }

  async function handleDelete(routeId: string) {
    setError(null);
    try {
      await deleteRoute.mutateAsync(routeId);
    } catch (submitError) {
      setError(getErrorMessage(submitError));
    }
  }

  const routes = routesQuery.data?.results ?? [];
  const health = healthQuery.data?.results ?? [];

  return (
    <div className="grid gap-6 lg:grid-cols-2">
      <Card
        title="Provider routes"
        description="Global role/tier routing rules. Only platform administrators can modify them."
      >
        {error && <InlineAlert message={error} />}
        {canManage ? (
          <form
            className="mb-4 space-y-2 rounded-md bg-slate-50 p-3"
            onSubmit={(event) => void handleCreate(event)}
          >
            <div className="grid gap-2 sm:grid-cols-2">
              <div>
                <label htmlFor="route-name" className="mb-1 block text-xs font-medium text-slate-700">
                  Route name
                </label>
                <input
                  id="route-name"
                  value={name}
                  onChange={(event) => setName(event.target.value)}
                  required
                  className="w-full rounded-md border border-slate-300 px-2 py-1.5 text-sm"
                />
              </div>
              <div>
                <label htmlFor="route-provider" className="mb-1 block text-xs font-medium text-slate-700">
                  Provider
                </label>
                <select
                  id="route-provider"
                  value={provider}
                  onChange={(event) => setProvider(event.target.value)}
                  className="w-full rounded-md border border-slate-300 px-2 py-1.5 text-sm"
                >
                  {PROVIDERS.map((value) => (
                    <option key={value} value={value}>
                      {value}
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label htmlFor="route-agent-role" className="mb-1 block text-xs font-medium text-slate-700">
                  Agent role
                </label>
                <input
                  id="route-agent-role"
                  value={agentRole}
                  onChange={(event) => setAgentRole(event.target.value)}
                  placeholder="recon"
                  className="w-full rounded-md border border-slate-300 px-2 py-1.5 text-sm"
                />
              </div>
              <div>
                <label htmlFor="route-tier" className="mb-1 block text-xs font-medium text-slate-700">
                  Capability tier
                </label>
                <input
                  id="route-tier"
                  value={capabilityTier}
                  onChange={(event) => setCapabilityTier(event.target.value)}
                  placeholder="reasoning"
                  className="w-full rounded-md border border-slate-300 px-2 py-1.5 text-sm"
                />
              </div>
              <div>
                <label htmlFor="route-model" className="mb-1 block text-xs font-medium text-slate-700">
                  Model
                </label>
                <input
                  id="route-model"
                  value={model}
                  onChange={(event) => setModel(event.target.value)}
                  className="w-full rounded-md border border-slate-300 px-2 py-1.5 text-sm"
                />
              </div>
              <div>
                <label htmlFor="route-priority" className="mb-1 block text-xs font-medium text-slate-700">
                  Priority
                </label>
                <input
                  id="route-priority"
                  type="number"
                  min={0}
                  value={priority}
                  onChange={(event) => setPriority(event.target.value)}
                  className="w-full rounded-md border border-slate-300 px-2 py-1.5 text-sm"
                />
              </div>
              <div className="sm:col-span-2">
                <label htmlFor="route-capabilities" className="mb-1 block text-xs font-medium text-slate-700">
                  Required capabilities
                </label>
                <input
                  id="route-capabilities"
                  value={capabilities}
                  onChange={(event) => setCapabilities(event.target.value)}
                  className="w-full rounded-md border border-slate-300 px-2 py-1.5 text-sm"
                />
              </div>
            </div>
            <Button type="submit" disabled={createRoute.isPending}>
              Add provider route
            </Button>
          </form>
        ) : (
          <p className="mb-4 text-xs text-slate-500">
            Sign in as a platform administrator to add or change routing rules.
          </p>
        )}
        {routesQuery.isLoading && <LoadingState label="Loading routes…" />}
        {routesQuery.isError && (
          <ErrorState
            title="Could not load provider routes"
            message={getErrorMessage(routesQuery.error)}
            onRetry={() => void routesQuery.refetch()}
          />
        )}
        {!routesQuery.isLoading && routes.length === 0 && (
          <EmptyState
            title="No global provider routes"
            description="Add role or capability routes or use the engagement model policy."
          />
        )}
        <ul className="space-y-2">
          {routes.map((route) => (
            <li
              key={route.id}
              className="rounded-md border border-slate-200 p-3 text-sm"
            >
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-medium text-slate-900">{route.name}</span>
                <StatusBadge value={route.enabled ? "ENABLED" : "DISABLED"} />
                <span className="text-xs text-slate-600">
                  {route.provider} / {route.model || "default"}
                </span>
                <span className="text-xs text-slate-500">
                  priority {route.priority}
                </span>
              </div>
              <p className="mt-1 text-xs text-slate-500">
                {route.agent_role ? `role ${route.agent_role}` : "any role"} ·{" "}
                {route.capability_tier
                  ? `tier ${route.capability_tier}`
                  : "any tier"}
                {route.required_capabilities.length > 0
                  ? ` · requires ${route.required_capabilities.join(", ")}`
                  : ""}
              </p>
              {canManage && (
                <div className="mt-2 flex flex-wrap gap-2">
                  <Button
                    variant="secondary"
                    onClick={() => void handleToggle(route.id, route.enabled)}
                    disabled={updateRoute.isPending}
                  >
                    {route.enabled ? "Disable" : "Enable"}
                  </Button>
                  <Button
                    variant="danger"
                    onClick={() => void handleDelete(route.id)}
                    disabled={deleteRoute.isPending}
                  >
                    Delete route
                  </Button>
                </div>
              )}
            </li>
          ))}
        </ul>
      </Card>

      <Card
        title="Provider health"
        description="Observed failures, cooldowns, and successes used for health-aware fallback."
      >
        {healthQuery.isLoading && <LoadingState label="Loading provider health…" />}
        {healthQuery.isError && (
          <ErrorState
            title="Could not load provider health"
            message={getErrorMessage(healthQuery.error)}
            onRetry={() => void healthQuery.refetch()}
          />
        )}
        {!healthQuery.isLoading && health.length === 0 && (
          <EmptyState
            title="No provider health records"
            description="Health appears after provider runs record successes or failures."
          />
        )}
        <ul className="space-y-2">
          {health.map((item) => (
            <li
              key={item.id}
              className="rounded-md border border-slate-200 p-3 text-sm"
            >
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-medium text-slate-900">
                  {item.provider} / {item.model || "default"}
                </span>
                <StatusBadge value={item.status} />
                <span className="text-xs text-slate-500">
                  failures {item.failure_count} (consecutive{" "}
                  {item.consecutive_failures}) · successes {item.success_count}
                </span>
              </div>
              {item.last_error_summary && (
                <p className="mt-1 text-xs text-red-700">
                  {item.last_error_code}: {item.last_error_summary}
                </p>
              )}
              {item.cooldown_until && (
                <p className="mt-1 text-xs text-amber-700">
                  Cooling down until {formatDateTime(item.cooldown_until)}
                </p>
              )}
            </li>
          ))}
        </ul>
      </Card>
    </div>
  );
}

function SecretCredentialCard({
  slug,
  credential,
}: {
  slug: string;
  credential: SecretCredential;
}) {
  const validateCredential = useValidateSecretCredential(slug);
  const rotateCredential = useRotateSecretCredential(slug);
  const revokeCredential = useRevokeSecretCredential(slug);
  const [newSecretRef, setNewSecretRef] = useState("");
  const [rationale, setRationale] = useState("");
  const [showRotate, setShowRotate] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function run(action: () => Promise<unknown>) {
    setError(null);
    try {
      await action();
    } catch (submitError) {
      setError(getErrorMessage(submitError));
    }
  }

  const revoked = credential.status === "REVOKED";

  return (
    <li className="rounded-md border border-slate-200 p-4 text-sm">
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-medium text-slate-900">{credential.name}</span>
        <StatusBadge value={credential.status} />
        <span className="text-xs text-slate-600">
          {credential.provider} · {credential.backend} · v{credential.version}
        </span>
      </div>
      <p className="mt-1 break-all font-mono text-xs text-slate-600">
        Reference: {credential.secret_ref || "—"}
      </p>
      <p className="mt-1 text-xs text-slate-500">
        {credential.rotation_interval_seconds > 0
          ? `Rotates every ${credential.rotation_interval_seconds}s · next ${credential.next_rotation_at ? formatDateTime(credential.next_rotation_at) : "not scheduled"}`
          : "Manual rotation"}
        {credential.last_validated_at
          ? ` · last validated ${formatDateTime(credential.last_validated_at)}`
          : ""}
      </p>
      {credential.last_error && (
        <p className="mt-1 text-xs text-red-700">{credential.last_error}</p>
      )}
      {error && (
        <div className="mt-2">
          <InlineAlert message={error} />
        </div>
      )}
      {!revoked && (
        <>
          <div className="mt-3 flex flex-wrap gap-2">
            <Button
              variant="secondary"
              disabled={validateCredential.isPending}
              onClick={() =>
                void run(() => validateCredential.mutateAsync(credential.id))
              }
            >
              Validate credential
            </Button>
            <Button
              variant="secondary"
              onClick={() => setShowRotate((current) => !current)}
            >
              {showRotate ? "Cancel rotation" : "Rotate reference"}
            </Button>
            <Button
              variant="danger"
              disabled={revokeCredential.isPending}
              onClick={() =>
                void run(() =>
                  revokeCredential.mutateAsync({
                    credentialId: credential.id,
                    rationale,
                  }),
                )
              }
            >
              Revoke credential
            </Button>
          </div>
          {showRotate && (
            <div className="mt-3 space-y-2 rounded-md bg-slate-50 p-3">
              <div>
                <label
                  htmlFor={`rotate-ref-${credential.id}`}
                  className="mb-1 block text-xs font-medium text-slate-700"
                >
                  New non-secret reference
                </label>
                <input
                  id={`rotate-ref-${credential.id}`}
                  value={newSecretRef}
                  onChange={(event) => setNewSecretRef(event.target.value)}
                  className="w-full rounded-md border border-slate-300 px-2 py-1.5 font-mono text-xs"
                />
              </div>
              <div>
                <label
                  htmlFor={`rotate-rationale-${credential.id}`}
                  className="mb-1 block text-xs font-medium text-slate-700"
                >
                  Rotation rationale
                </label>
                <input
                  id={`rotate-rationale-${credential.id}`}
                  value={rationale}
                  onChange={(event) => setRationale(event.target.value)}
                  className="w-full rounded-md border border-slate-300 px-2 py-1.5 text-sm"
                />
              </div>
              <Button
                disabled={rotateCredential.isPending}
                onClick={() =>
                  void run(async () => {
                    await rotateCredential.mutateAsync({
                      credentialId: credential.id,
                      input: {
                        new_secret_ref: newSecretRef,
                        rationale,
                      },
                    });
                    setNewSecretRef("");
                    setShowRotate(false);
                  })
                }
              >
                Rotate credential
              </Button>
            </div>
          )}
        </>
      )}
    </li>
  );
}

function SecretsPanel({ slug }: { slug: string }) {
  const credentialsQuery = useSecretCredentials(slug);
  const auditsQuery = useSecretAccessAudits(slug);
  const createCredential = useCreateSecretCredential(slug);

  const [provider, setProvider] = useState("openrouter");
  const [name, setName] = useState("");
  const [backend, setBackend] = useState<SecretBackend>("ENV");
  const [secretRef, setSecretRef] = useState("");
  const [optionsText, setOptionsText] = useState("{}");
  const [rotationSeconds, setRotationSeconds] = useState("0");
  const [error, setError] = useState<string | null>(null);

  async function handleCreate(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError(null);
    try {
      const options = parseJsonObject(optionsText, "Backend options");
      await createCredential.mutateAsync({
        provider,
        name,
        backend,
        secret_ref: secretRef,
        options,
        rotation_interval_seconds: Number(rotationSeconds) || 0,
      });
      setName("");
      setSecretRef("");
      setOptionsText("{}");
    } catch (submitError) {
      setError(getErrorMessage(submitError));
    }
  }

  const credentials = credentialsQuery.data?.results ?? [];
  const audits = auditsQuery.data?.results ?? [];

  return (
    <div className="grid gap-6 lg:grid-cols-2">
      <Card
        title="Secret credentials"
        description="Store non-secret references only. Secret values are resolved at runtime from the configured backend and are never stored, shown, or logged."
      >
        {error && <InlineAlert message={error} />}
        <form
          className="mb-4 space-y-2 rounded-md bg-slate-50 p-3"
          onSubmit={(event) => void handleCreate(event)}
        >
          <div className="grid gap-2 sm:grid-cols-2">
            <div>
              <label htmlFor="secret-provider" className="mb-1 block text-xs font-medium text-slate-700">
                Provider
              </label>
              <select
                id="secret-provider"
                value={provider}
                onChange={(event) => setProvider(event.target.value)}
                className="w-full rounded-md border border-slate-300 px-2 py-1.5 text-sm"
              >
                {PROVIDERS.map((value) => (
                  <option key={value} value={value}>
                    {value}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label htmlFor="secret-backend" className="mb-1 block text-xs font-medium text-slate-700">
                Secret backend
              </label>
              <select
                id="secret-backend"
                value={backend}
                onChange={(event) =>
                  setBackend(event.target.value as SecretBackend)
                }
                className="w-full rounded-md border border-slate-300 px-2 py-1.5 text-sm"
              >
                {SECRET_BACKENDS.map((item) => (
                  <option key={item.value} value={item.value}>
                    {item.label}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label htmlFor="secret-name" className="mb-1 block text-xs font-medium text-slate-700">
                Credential name
              </label>
              <input
                id="secret-name"
                value={name}
                onChange={(event) => setName(event.target.value)}
                required
                className="w-full rounded-md border border-slate-300 px-2 py-1.5 text-sm"
              />
            </div>
            <div>
              <label htmlFor="secret-ref" className="mb-1 block text-xs font-medium text-slate-700">
                Non-secret reference
              </label>
              <input
                id="secret-ref"
                value={secretRef}
                onChange={(event) => setSecretRef(event.target.value)}
                placeholder="secret path, ARN, or env var name"
                className="w-full rounded-md border border-slate-300 px-2 py-1.5 font-mono text-xs"
              />
            </div>
            <div>
              <label htmlFor="secret-rotation" className="mb-1 block text-xs font-medium text-slate-700">
                Rotation interval (seconds)
              </label>
              <input
                id="secret-rotation"
                type="number"
                min={0}
                value={rotationSeconds}
                onChange={(event) => setRotationSeconds(event.target.value)}
                className="w-full rounded-md border border-slate-300 px-2 py-1.5 text-sm"
              />
            </div>
            <div>
              <label htmlFor="secret-options" className="mb-1 block text-xs font-medium text-slate-700">
                Backend options (JSON)
              </label>
              <input
                id="secret-options"
                value={optionsText}
                onChange={(event) => setOptionsText(event.target.value)}
                className="w-full rounded-md border border-slate-300 px-2 py-1.5 font-mono text-xs"
              />
            </div>
          </div>
          <p className="text-xs text-slate-500">
            Never enter secret values here; only reference metadata is accepted.
          </p>
          <Button type="submit" disabled={createCredential.isPending}>
            Register credential reference
          </Button>
        </form>

        {credentialsQuery.isLoading && (
          <LoadingState label="Loading credential references…" />
        )}
        {credentialsQuery.isError && (
          <ErrorState
            title="Could not load credential references"
            message={getErrorMessage(credentialsQuery.error)}
            onRetry={() => void credentialsQuery.refetch()}
          />
        )}
        {!credentialsQuery.isLoading && credentials.length === 0 && (
          <EmptyState
            title="No credential references"
            description="Register a Vault, cloud secret manager, or environment variable reference for this engagement."
          />
        )}
        <ul className="space-y-3">
          {credentials.map((credential) => (
            <SecretCredentialCard
              key={credential.id}
              slug={slug}
              credential={credential}
            />
          ))}
        </ul>
      </Card>

      <Card
        title="Secret access audit"
        description="Sanitized records of resolve, validate, rotate, register, update, and revoke actions. Values are never recorded."
      >
        {auditsQuery.isLoading && <LoadingState label="Loading secret audit…" />}
        {auditsQuery.isError && (
          <ErrorState
            title="Could not load secret audit"
            message={getErrorMessage(auditsQuery.error)}
            onRetry={() => void auditsQuery.refetch()}
          />
        )}
        {!auditsQuery.isLoading && audits.length === 0 && (
          <EmptyState
            title="No secret access events"
            description="Credential registration, validation, rotation, revocation, and runtime resolution are audited here."
          />
        )}
        <ul className="divide-y divide-slate-100 text-xs">
          {audits.map((audit) => (
            <li key={audit.id} className="py-2">
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-medium text-slate-900">
                  {audit.action}
                </span>
                <StatusBadge value={audit.success ? "OK" : "FAILED"} />
                <span className="text-slate-600">
                  {audit.provider}/{audit.secret_name} ({audit.backend})
                </span>
                <span className="text-slate-500">
                  {formatDateTime(audit.created_at)}
                </span>
              </div>
              {audit.detail && (
                <p className="mt-1 text-slate-600">{audit.detail}</p>
              )}
              {audit.actor_name && (
                <p className="mt-0.5 text-slate-500">by {audit.actor_name}</p>
              )}
            </li>
          ))}
        </ul>
      </Card>
    </div>
  );
}

export function AgentConfigurationPage() {
  const { slug = "" } = useParams<{ slug: string }>();

  if (!slug) {
    return (
      <ErrorState
        title="Engagement not specified"
        message="Choose an engagement before configuring provider routing and secrets."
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
        title="Provider routing & credentials"
        description="Model policies, provider/model routes with health-aware fallback, and engagement-scoped secret manager references."
      />

      <div className="space-y-6">
        <EffectiveRoutingPanel slug={slug} />
        <ModelPolicyPanel slug={slug} />
        <ProviderRoutesPanel />
        <SecretsPanel slug={slug} />
      </div>
    </>
  );
}
