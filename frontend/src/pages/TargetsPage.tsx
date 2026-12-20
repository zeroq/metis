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
  useCreateEndpoint,
  useCreateTarget,
  useEndpoints,
  useTargets,
} from "../hooks/useMetisQueries";
import { getErrorMessage } from "../lib/errors";
import { formatDateTime } from "../lib/format";
import type { DiscoveredTargetKind } from "../types/api";

const targetKinds: DiscoveredTargetKind[] = ["DOMAIN", "IP", "CIDR", "URL"];

export function TargetsPage() {
  const { slug = "" } = useParams<{ slug: string }>();
  const targetsQuery = useTargets(slug);
  const endpointsQuery = useEndpoints(slug);
  const createTarget = useCreateTarget(slug);
  const createEndpoint = useCreateEndpoint(slug);

  const [kind, setKind] = useState<DiscoveredTargetKind>("DOMAIN");
  const [identifier, setIdentifier] = useState("");
  const [targetName, setTargetName] = useState("");
  const [source, setSource] = useState("manual");
  const [targetError, setTargetError] = useState<string | null>(null);

  const [endpointTargetId, setEndpointTargetId] = useState("");
  const [method, setMethod] = useState("GET");
  const [scheme, setScheme] = useState("https");
  const [host, setHost] = useState("");
  const [path, setPath] = useState("/");
  const [endpointError, setEndpointError] = useState<string | null>(null);

  const targets = targetsQuery.data?.results ?? [];
  const endpoints = endpointsQuery.data?.results ?? [];
  const selectedTargetId = endpointTargetId || targets[0]?.id || "";

  async function handleCreateTarget(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setTargetError(null);
    try {
      await createTarget.mutateAsync({
        kind,
        identifier,
        name: targetName,
        discovery_source: source,
      });
      setIdentifier("");
      setTargetName("");
    } catch (error) {
      setTargetError(getErrorMessage(error));
    }
  }

  async function handleCreateEndpoint(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setEndpointError(null);
    if (!selectedTargetId) {
      setEndpointError("Create or select a target first.");
      return;
    }
    try {
      await createEndpoint.mutateAsync({
        target_id: selectedTargetId,
        method,
        scheme,
        host,
        path,
      });
      setHost("");
      setPath("/");
    } catch (error) {
      setEndpointError(getErrorMessage(error));
    }
  }

  if (!slug) {
    return (
      <ErrorState
        title="Engagement not specified"
        message="Choose an engagement before viewing targets."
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
        title="Targets and endpoints"
        description="Stable target identities, normalized endpoints, duplicate provenance, and linked work."
      />

      <div className="grid gap-6 lg:grid-cols-2">
        <Card
          title="Discover target"
          description="Duplicate discoveries reuse the same stable ID and append provenance."
        >
          {targetError && (
            <div className="mb-3">
              <InlineAlert message={targetError} />
            </div>
          )}
          <form
            className="space-y-3"
            onSubmit={(event) => void handleCreateTarget(event)}
          >
            <div className="grid gap-3 sm:grid-cols-2">
              <div>
                <label
                  htmlFor="target-kind"
                  className="mb-1 block text-sm font-medium text-slate-700"
                >
                  Kind
                </label>
                <select
                  id="target-kind"
                  value={kind}
                  onChange={(event) =>
                    setKind(event.target.value as DiscoveredTargetKind)
                  }
                  className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
                >
                  {targetKinds.map((value) => (
                    <option key={value} value={value}>
                      {value}
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label
                  htmlFor="target-source"
                  className="mb-1 block text-sm font-medium text-slate-700"
                >
                  Discovery source
                </label>
                <input
                  id="target-source"
                  value={source}
                  onChange={(event) => setSource(event.target.value)}
                  className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
                />
              </div>
            </div>
            <div>
              <label
                htmlFor="target-identifier"
                className="mb-1 block text-sm font-medium text-slate-700"
              >
                Identifier
              </label>
              <input
                id="target-identifier"
                value={identifier}
                onChange={(event) => setIdentifier(event.target.value)}
                required
                placeholder="app.example.local"
                className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
              />
            </div>
            <div>
              <label
                htmlFor="target-name"
                className="mb-1 block text-sm font-medium text-slate-700"
              >
                Name
              </label>
              <input
                id="target-name"
                value={targetName}
                onChange={(event) => setTargetName(event.target.value)}
                className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
              />
            </div>
            <Button type="submit" disabled={createTarget.isPending}>
              {createTarget.isPending ? "Saving…" : "Discover target"}
            </Button>
          </form>
        </Card>

        <Card
          title="Discover endpoint"
          description="Security-relevant method, auth context, parameter shape, and behavior remain distinct variants."
        >
          {endpointError && (
            <div className="mb-3">
              <InlineAlert message={endpointError} />
            </div>
          )}
          <form
            className="space-y-3"
            onSubmit={(event) => void handleCreateEndpoint(event)}
          >
            <div>
              <label
                htmlFor="endpoint-target"
                className="mb-1 block text-sm font-medium text-slate-700"
              >
                Target
              </label>
              <select
                id="endpoint-target"
                value={selectedTargetId}
                onChange={(event) => setEndpointTargetId(event.target.value)}
                className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
              >
                {targets.length === 0 && (
                  <option value="">No targets yet</option>
                )}
                {targets.map((target) => (
                  <option key={target.id} value={target.id}>
                    {target.kind}:{target.identifier}
                  </option>
                ))}
              </select>
            </div>
            <div className="grid gap-3 sm:grid-cols-3">
              <div>
                <label
                  htmlFor="endpoint-method"
                  className="mb-1 block text-sm font-medium text-slate-700"
                >
                  Method
                </label>
                <input
                  id="endpoint-method"
                  value={method}
                  onChange={(event) => setMethod(event.target.value)}
                  className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
                />
              </div>
              <div>
                <label
                  htmlFor="endpoint-scheme"
                  className="mb-1 block text-sm font-medium text-slate-700"
                >
                  Scheme
                </label>
                <input
                  id="endpoint-scheme"
                  value={scheme}
                  onChange={(event) => setScheme(event.target.value)}
                  className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
                />
              </div>
              <div>
                <label
                  htmlFor="endpoint-host"
                  className="mb-1 block text-sm font-medium text-slate-700"
                >
                  Host
                </label>
                <input
                  id="endpoint-host"
                  value={host}
                  onChange={(event) => setHost(event.target.value)}
                  className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
                />
              </div>
            </div>
            <div>
              <label
                htmlFor="endpoint-path"
                className="mb-1 block text-sm font-medium text-slate-700"
              >
                Path
              </label>
              <input
                id="endpoint-path"
                value={path}
                onChange={(event) => setPath(event.target.value)}
                className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
              />
            </div>
            <Button type="submit" disabled={createEndpoint.isPending}>
              {createEndpoint.isPending ? "Saving…" : "Discover endpoint"}
            </Button>
          </form>
        </Card>
      </div>

      <div className="mt-6 grid gap-6 lg:grid-cols-2">
        <Card title="Targets">
          {targetsQuery.isLoading && <LoadingState label="Loading targets…" />}
          {targetsQuery.isError && (
            <ErrorState
              title="Could not load targets"
              message={getErrorMessage(targetsQuery.error)}
              onRetry={() => void targetsQuery.refetch()}
            />
          )}
          {targetsQuery.data && targets.length === 0 && (
            <EmptyState title="No targets discovered yet" />
          )}
          {targets.length > 0 && (
            <ul className="space-y-3" aria-label="Targets">
              {targets.map((target) => (
                <li
                  key={target.id}
                  className="rounded-md border border-slate-200 p-3"
                >
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono text-sm text-slate-900">
                      {target.kind}:{target.identifier}
                    </span>
                    <StatusBadge value={target.validation_status} />
                    <StatusBadge value={target.confidence} />
                  </div>
                  {target.name && (
                    <p className="mt-1 text-sm text-slate-700">{target.name}</p>
                  )}
                  <p className="mt-1 text-xs text-slate-500">
                    {target.endpoint_count} endpoints · {target.task_ids.length} tasks ·{" "}
                    {target.finding_ids.length} findings ·{" "}
                    {target.evidence_ids.length} evidence · provenance{" "}
                    {target.provenance.length}
                  </p>
                  <p className="mt-0.5 text-xs text-slate-500">
                    {target.discovery_source || "manual"} · first seen{" "}
                    {formatDateTime(target.first_seen_at)}
                  </p>
                </li>
              ))}
            </ul>
          )}
        </Card>

        <Card title="Endpoints">
          {endpointsQuery.isLoading && (
            <LoadingState label="Loading endpoints…" />
          )}
          {endpointsQuery.isError && (
            <ErrorState
              title="Could not load endpoints"
              message={getErrorMessage(endpointsQuery.error)}
              onRetry={() => void endpointsQuery.refetch()}
            />
          )}
          {endpointsQuery.data && endpoints.length === 0 && (
            <EmptyState title="No endpoints discovered yet" />
          )}
          {endpoints.length > 0 && (
            <ul className="space-y-3" aria-label="Endpoints">
              {endpoints.map((endpoint) => (
                <li
                  key={endpoint.id}
                  className="rounded-md border border-slate-200 p-3"
                >
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono text-sm text-slate-900">
                      {endpoint.method} {endpoint.url}
                    </span>
                    <StatusBadge value={endpoint.validation_status} />
                  </div>
                  {endpoint.behavior && (
                    <p className="mt-1 text-sm text-slate-700">
                      {endpoint.behavior}
                    </p>
                  )}
                  <p className="mt-1 text-xs text-slate-500">
                    {endpoint.auth_context || "no auth context"} · params{" "}
                    {endpoint.parameter_shape.join(", ") || "none"} ·{" "}
                    {endpoint.evidence_ids.length} evidence ·{" "}
                    {endpoint.finding_ids.length} findings
                  </p>
                </li>
              ))}
            </ul>
          )}
        </Card>
      </div>
    </>
  );
}
