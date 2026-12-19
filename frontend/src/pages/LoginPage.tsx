import { useState, type FormEvent } from "react";
import { Navigate, useLocation, useNavigate } from "react-router-dom";

import { Button } from "../components/ui/Button";
import { Card } from "../components/ui/Card";
import {
  ErrorState,
  InlineAlert,
  LoadingState,
} from "../components/ui/StatePanels";
import { useLogin, useSession } from "../hooks/useMetisQueries";
import { getErrorMessage } from "../lib/errors";

export function LoginPage() {
  const session = useSession();
  const login = useLogin();
  const navigate = useNavigate();
  const location = useLocation();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);

  const from =
    (location.state as { from?: string } | null)?.from ?? "/";

  if (session.isLoading) {
    return (
      <div className="mx-auto max-w-md px-4 py-16">
        <LoadingState label="Checking session…" />
      </div>
    );
  }
  if (session.isError) {
    return (
      <div className="mx-auto max-w-md px-4 py-16">
        <ErrorState
          title="Could not verify session"
          message={getErrorMessage(session.error)}
          onRetry={() => void session.refetch()}
        />
      </div>
    );
  }
  if (session.data?.authenticated) {
    return <Navigate to={from} replace />;
  }

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError(null);
    if (!username.trim() || !password) {
      setError("Username and password are required.");
      return;
    }
    try {
      await login.mutateAsync({
        username: username.trim(),
        password,
      });
      navigate(from, { replace: true });
    } catch (submitError) {
      setError(getErrorMessage(submitError));
    }
  }

  return (
    <main
      id="main-content"
      className="mx-auto flex min-h-screen w-full max-w-md flex-col justify-center px-4 py-12"
    >
      <div className="mb-6 flex items-center gap-3">
        <span
          aria-hidden="true"
          className="flex h-10 w-10 items-center justify-center rounded-md bg-sky-800 text-sm font-bold text-white"
        >
          M
        </span>
        <div>
          <p className="text-xl font-bold tracking-tight text-slate-900">
            METIS
          </p>
          <p className="text-xs text-slate-500">
            Authorized assessment collaboration
          </p>
        </div>
      </div>

      <Card
        title="Sign in"
        description="Use your METIS operator account. Sessions use secure cookies and CSRF protection."
      >
        <form
          onSubmit={(event) => void handleSubmit(event)}
          className="space-y-4"
        >
          {error && <InlineAlert message={error} />}

          <div>
            <label
              htmlFor="login-username"
              className="block text-sm font-medium text-slate-900"
            >
              Username
            </label>
            <input
              id="login-username"
              name="username"
              type="text"
              autoComplete="username"
              required
              value={username}
              onChange={(event) => setUsername(event.target.value)}
              className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
            />
          </div>

          <div>
            <label
              htmlFor="login-password"
              className="block text-sm font-medium text-slate-900"
            >
              Password
            </label>
            <input
              id="login-password"
              name="password"
              type="password"
              autoComplete="current-password"
              required
              value={password}
              onChange={(event) => setPassword(event.target.value)}
              className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
            />
          </div>

          <Button
            type="submit"
            className="w-full"
            disabled={login.isPending}
          >
            {login.isPending ? "Signing in…" : "Sign in"}
          </Button>
        </form>
      </Card>

      <p className="mt-6 text-center text-xs text-slate-500">
        For authorized penetration testing engagements only. All activity is
        attributable and audited.
      </p>
    </main>
  );
}
