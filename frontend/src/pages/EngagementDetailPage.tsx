import { Link, useParams } from "react-router-dom";

import { Card } from "../components/ui/Card";
import {
  EmptyState,
  ErrorState,
  LoadingState,
} from "../components/ui/StatePanels";
import {
  PageHeader,
  StatusBadge,
} from "../components/ui/StatusBadge";
import {
  useAuditEvents,
  useEngagement,
  useScopeRules,
} from "../hooks/useMetisQueries";
import { getErrorMessage } from "../lib/errors";
import { formatDateTime } from "../lib/format";

export function EngagementDetailPage() {
  const { slug = "" } = useParams<{ slug: string }>();
  const engagementQuery = useEngagement(slug);
  const scopeQuery = useScopeRules(slug);
  const auditQuery = useAuditEvents(slug);

  if (!slug) {
    return (
      <ErrorState
        title="Engagement not specified"
        message="Return to the engagement list and choose an engagement."
      />
    );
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

      {engagementQuery.isLoading && (
        <LoadingState label="Loading engagement…" />
      )}
      {engagementQuery.isError && (
        <ErrorState
          title="Could not load engagement"
          message={getErrorMessage(engagementQuery.error)}
          onRetry={() => void engagementQuery.refetch()}
        />
      )}
      {engagementQuery.data && (
        <>
          <PageHeader
            title={engagementQuery.data.name}
            description={
              <>
                <span className="font-mono text-xs">{engagementQuery.data.slug}</span>
                {engagementQuery.data.description
                  ? ` — ${engagementQuery.data.description}`
                  : ""}
              </>
            }
            actions={<StatusBadge value={engagementQuery.data.status} />}
          />

          <div className="grid gap-6 lg:grid-cols-2">
            <Card title="Engagement metadata">
              <dl className="grid gap-4 text-sm sm:grid-cols-2">
                <div>
                  <dt className="text-xs uppercase tracking-wide text-slate-500">
                    Created by
                  </dt>
                  <dd className="mt-1 text-slate-800">
                    {engagementQuery.data.created_by}
                  </dd>
                </div>
                <div>
                  <dt className="text-xs uppercase tracking-wide text-slate-500">
                    Git document commit
                  </dt>
                  <dd className="mt-1 break-all font-mono text-xs text-slate-800">
                    {engagementQuery.data.git_commit_hash || "—"}
                  </dd>
                </div>
                <div>
                  <dt className="text-xs uppercase tracking-wide text-slate-500">
                    Allowed tools
                  </dt>
                  <dd className="mt-1 text-slate-800">
                    {engagementQuery.data.allowed_tools.length > 0
                      ? engagementQuery.data.allowed_tools.join(", ")
                      : "None"}
                  </dd>
                </div>
                <div>
                  <dt className="text-xs uppercase tracking-wide text-slate-500">
                    Isolation required
                  </dt>
                  <dd className="mt-1 text-slate-800">
                    {engagementQuery.data.execution_policy.require_isolation
                      ? "Yes"
                      : "No"}
                  </dd>
                </div>
              </dl>
            </Card>

            <Card
              title="Scope rules"
              description="Explicit allowed and excluded assessment targets."
            >
              {scopeQuery.isLoading && (
                <LoadingState label="Loading scope rules…" />
              )}
              {scopeQuery.isError && (
                <ErrorState
                  title="Could not load scope rules"
                  message={getErrorMessage(scopeQuery.error)}
                  onRetry={() => void scopeQuery.refetch()}
                />
              )}
              {scopeQuery.data && scopeQuery.data.results.length === 0 && (
                <EmptyState
                  title="No scope rules defined"
                  description="Scope defaults to deny until rules are added."
                />
              )}
              {scopeQuery.data && scopeQuery.data.results.length > 0 && (
                <ul className="space-y-3">
                  {scopeQuery.data.results.map((rule) => (
                    <li
                      key={rule.id}
                      className="rounded-md border border-slate-200 p-3"
                    >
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
                    </li>
                  ))}
                </ul>
              )}
            </Card>
          </div>

          <div className="mt-6">
            <Card
              title="Audit events"
              description="Persisted record of engagement and scope changes."
            >
              {auditQuery.isLoading && (
                <LoadingState label="Loading audit events…" />
              )}
              {auditQuery.isError && (
                <ErrorState
                  title="Could not load audit events"
                  message={getErrorMessage(auditQuery.error)}
                  onRetry={() => void auditQuery.refetch()}
                />
              )}
              {auditQuery.data && auditQuery.data.results.length === 0 && (
                <EmptyState title="No audit events recorded" />
              )}
              {auditQuery.data && auditQuery.data.results.length > 0 && (
                <ol className="space-y-3">
                  {auditQuery.data.results.map((event) => (
                    <li
                      key={event.id}
                      className="border-l-2 border-slate-200 pl-3"
                    >
                      <p className="text-sm text-slate-900">{event.summary}</p>
                      <p className="mt-0.5 text-xs text-slate-500">
                        {event.actor ?? "system"} ·{" "}
                        <time dateTime={event.created_at}>
                          {formatDateTime(event.created_at)}
                        </time>{" "}
                        · {event.action}
                      </p>
                    </li>
                  ))}
                </ol>
              )}
            </Card>
          </div>
        </>
      )}
    </>
  );
}
