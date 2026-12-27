import { useState } from "react";
import { NavLink, Outlet, useNavigate } from "react-router-dom";

import { useLogout, useSession } from "../hooks/useMetisQueries";
import { getErrorMessage } from "../lib/errors";
import { Button } from "./ui/Button";
import { InlineAlert } from "./ui/StatePanels";

const navItems = [
  { to: "/", label: "Dashboard", end: true },
  { to: "/engagements", label: "Engagements", end: false },
  { to: "/settings/provider-defaults", label: "Provider defaults", end: false },
];

export function Layout() {
  const session = useSession();
  const logout = useLogout();
  const navigate = useNavigate();
  const [logoutError, setLogoutError] = useState<string | null>(null);

  async function handleLogout() {
    setLogoutError(null);
    try {
      await logout.mutateAsync();
      navigate("/login", { replace: true });
    } catch (error) {
      setLogoutError(getErrorMessage(error));
    }
  }

  return (
    <div className="flex min-h-screen flex-col">
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:absolute focus:left-4 focus:top-4 focus:z-50 focus:rounded focus:bg-white focus:px-3 focus:py-2 focus:text-sky-800 focus:shadow"
      >
        Skip to main content
      </a>
      <header className="border-b border-slate-200 bg-white">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-4 px-4 py-4 sm:px-6">
          <div className="flex items-center gap-3">
            <span
              aria-hidden="true"
              className="flex h-9 w-9 items-center justify-center rounded-md bg-sky-800 text-sm font-bold text-white"
            >
              M
            </span>
            <div>
              <p className="text-lg font-bold leading-tight tracking-tight">
                METIS
              </p>
              <p className="text-xs text-slate-500">
                Authorized assessment collaboration
              </p>
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-4">
            <nav aria-label="Primary">
              <ul className="flex items-center gap-1">
                {navItems.map((item) => (
                  <li key={item.to}>
                    <NavLink
                      to={item.to}
                      end={item.end}
                      className={({ isActive }) =>
                        `rounded-md px-3 py-2 text-sm font-medium transition-colors ${
                          isActive
                            ? "bg-sky-50 text-sky-800"
                            : "text-slate-600 hover:bg-slate-100 hover:text-slate-900"
                        }`
                      }
                    >
                      {item.label}
                    </NavLink>
                  </li>
                ))}
              </ul>
            </nav>
            <div className="flex items-center gap-2 border-l border-slate-200 pl-3">
              <span className="text-sm text-slate-600">
                {session.data?.user?.username}
              </span>
              <Button
                variant="secondary"
                onClick={() => void handleLogout()}
                disabled={logout.isPending}
              >
                {logout.isPending ? "Signing out…" : "Sign out"}
              </Button>
            </div>
          </div>
        </div>
        {logoutError && (
          <div className="mx-auto max-w-6xl px-4 pb-4 sm:px-6">
            <InlineAlert message={logoutError} />
          </div>
        )}
      </header>
      <main
        id="main-content"
        className="mx-auto w-full max-w-6xl flex-1 px-4 py-8 sm:px-6"
      >
        <Outlet />
      </main>
      <footer className="border-t border-slate-200 bg-white">
        <div className="mx-auto max-w-6xl px-4 py-4 text-xs text-slate-500 sm:px-6">
          For authorized penetration testing engagements only. All activity is
          attributable and audited.
        </div>
      </footer>
    </div>
  );
}
