import { Link } from "react-router-dom";

import { Button } from "../components/ui/Button";
import { Card } from "../components/ui/Card";
import { ErrorState, LoadingState } from "../components/ui/StatePanels";
import { PageHeader, StatusBadge } from "../components/ui/StatusBadge";
import { useHealth } from "../hooks/useMetisQueries";
import { getErrorMessage } from "../lib/errors";

export function DashboardPage() {
  const healthQuery = useHealth();

  return (
    <>
      <PageHeader
        title="Dashboard"
        description="Operator overview for authorized assessment engagements. Engagement-level data appears after you open an accessible engagement."
        actions={
          <Link to="/engagements">
            <Button variant="secondary">View engagements</Button>
          </Link>
        }
      />
      <div className="grid gap-6 md:grid-cols-2">
        <Card
          title="Service health"
          description="Current status reported by the Django web process."
        >
          {healthQuery.isLoading && <LoadingState label="Checking API health…" />}
          {healthQuery.isError && (
            <ErrorState
              title="Health check failed"
              message={getErrorMessage(healthQuery.error)}
              onRetry={() => void healthQuery.refetch()}
            />
          )}
          {healthQuery.data && (
            <div className="flex items-center justify-between gap-4">
              <div>
                <p className="text-sm font-medium text-slate-900">
                  {healthQuery.data.service}
                </p>
                <p className="text-sm text-slate-600">
                  API responded successfully.
                </p>
              </div>
              <StatusBadge
                value={healthQuery.data.status.toUpperCase()}
                tone={healthQuery.data.status === "ok" ? "success" : "danger"}
              />
            </div>
          )}
        </Card>
        <Card
          title="Engagements"
          description="Manage reviewable scope, execution policy, and collaboration records."
        >
          <p className="text-sm text-slate-600">
            Only engagements you created, are a member of, or are authorized to
            administer are available through the API.
          </p>
          <Link
            to="/engagements"
            className="mt-4 inline-block text-sm font-medium text-sky-700 hover:text-sky-900 hover:underline"
          >
            Open engagement list
          </Link>
        </Card>
      </div>
    </>
  );
}
