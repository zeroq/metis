import { Link, NavLink, Outlet, useParams } from "react-router-dom";

const navItems: Array<{
  path: string;
  label: string;
  end?: boolean;
}> = [
  { path: "", label: "Overview", end: true },
  { path: "scope", label: "Scope entries" },
  { path: "targets", label: "Targets & endpoints" },
  { path: "evidence", label: "Evidence browser" },
  { path: "traffic", label: "HTTP traffic" },
  { path: "findings", label: "Findings" },
  { path: "approvals", label: "Approvals" },
  { path: "agent-runs", label: "Agent runs" },
  { path: "collaboration", label: "Collaboration routing" },
  { path: "inbox", label: "Human inbox" },
  { path: "agent-config", label: "Provider & secrets" },
  { path: "reports", label: "Reports" },
  { path: "knowledge", label: "Knowledge" },
  { path: "audit", label: "Audit" },
];

export function EngagementLayout() {
  const { slug = "" } = useParams<{ slug: string }>();

  if (!slug) {
    return <Outlet />;
  }

  const basePath = `/engagements/${encodeURIComponent(slug)}`;

  return (
    <div className="grid gap-6 lg:grid-cols-[13rem_minmax(0,1fr)]">
      <aside className="lg:sticky lg:top-6 lg:self-start">
        <nav
          aria-label="Engagement navigation"
          className="rounded-lg border border-slate-200 bg-white p-3"
        >
          <p className="mb-2 px-2 text-xs font-semibold uppercase tracking-wide text-slate-500">
            Engagement
          </p>
          <ul className="space-y-1">
            {navItems.map((item) => (
              <li key={item.path || "overview"}>
                <NavLink
                  to={item.path ? `${basePath}/${item.path}` : basePath}
                  end={item.end}
                  className={({ isActive }) =>
                    `block rounded-md px-2 py-1.5 text-sm transition-colors ${
                      isActive
                        ? "bg-sky-50 font-semibold text-sky-900"
                        : "text-slate-700 hover:bg-slate-100 hover:text-slate-900"
                    }`
                  }
                >
                  {item.label}
                </NavLink>
              </li>
            ))}
          </ul>
          <div className="mt-3 border-t border-slate-200 pt-3">
            <Link
              to="/engagements"
              className="block px-2 text-xs text-sky-700 hover:text-sky-900 hover:underline"
            >
              All engagements
            </Link>
          </div>
        </nav>
      </aside>
      <div className="min-w-0">
        <Outlet />
      </div>
    </div>
  );
}
