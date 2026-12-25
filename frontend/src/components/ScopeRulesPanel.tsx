import { Link } from "react-router-dom";

import { useScopeRules } from "../hooks/useMetisQueries";
import { getErrorMessage } from "../lib/errors";
import { Card } from "./ui/Card";
import { buttonClassName } from "./ui/buttonStyles";
import { ErrorState, LoadingState } from "./ui/StatePanels";

interface ScopeRulesPanelProps {
  slug: string;
}

export function ScopeRulesPanel({ slug }: ScopeRulesPanelProps) {
  const query = useScopeRules(slug);
  const count = query.data?.count ?? 0;

  return (
    <Card
      title="Scope rules"
      description="Explicit allowed and excluded assessment targets. Individual entries are shown on a separate paginated page so large ranges stay navigable."
      actions={
        <Link
          to={`/engagements/${encodeURIComponent(slug)}/scope`}
          className={buttonClassName("secondary")}
        >
          Manage scope entries
        </Link>
      }
    >
      {query.isLoading && <LoadingState label="Loading scope rules…" />}
      {query.isError && (
        <ErrorState
          title="Could not load scope rules"
          message={getErrorMessage(query.error)}
          onRetry={() => void query.refetch()}
        />
      )}
      {query.data && (
        <div className="space-y-2 text-sm">
          <p className="font-medium text-slate-900">
            {count} scope {count === 1 ? "rule" : "rules"} defined
          </p>
          <p className="text-slate-600">
            Open the scope entries page to add, edit, delete, or page through
            individual allowed and excluded targets.
          </p>
        </div>
      )}
    </Card>
  );
}
