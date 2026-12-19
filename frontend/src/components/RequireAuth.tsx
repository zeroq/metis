import { Navigate, Outlet, useLocation } from "react-router-dom";

import { useSession } from "../hooks/useMetisQueries";
import { getErrorMessage } from "../lib/errors";
import { ErrorState, LoadingState } from "./ui/StatePanels";

export function RequireAuth() {
  const session = useSession();
  const location = useLocation();

  if (session.isLoading) {
    return (
      <div className="mx-auto max-w-6xl px-4 py-12 sm:px-6">
        <LoadingState label="Checking session…" />
      </div>
    );
  }
  if (session.isError) {
    return (
      <div className="mx-auto max-w-6xl px-4 py-12 sm:px-6">
        <ErrorState
          title="Could not verify session"
          message={getErrorMessage(session.error)}
          onRetry={() => void session.refetch()}
        />
      </div>
    );
  }
  if (!session.data?.authenticated) {
    return (
      <Navigate
        to="/login"
        replace
        state={{ from: `${location.pathname}${location.search}` }}
      />
    );
  }
  return <Outlet />;
}
