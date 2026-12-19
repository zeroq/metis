import { Link } from "react-router-dom";

import { EmptyState } from "../components/ui/StatePanels";

export function NotFoundPage() {
  return (
    <EmptyState
      title="Page not found"
      description="The requested page does not exist."
      action={
        <Link
          to="/"
          className="text-sm font-medium text-sky-700 hover:text-sky-900 hover:underline"
        >
          Return to dashboard
        </Link>
      }
    />
  );
}
