import { useState, type FormEvent } from "react";
import { ErrorBanner, Field } from "../components/ui";
import { useAuth } from "../lib/auth";
import { useAction } from "../lib/hooks";

export function LoginPage() {
  const { login } = useAuth();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const action = useAction();

  const submit = (e: FormEvent) => {
    e.preventDefault();
    void action.run(() => login(username.trim(), password));
  };

  return (
    <div className="flex h-full items-center justify-center p-4">
      <form onSubmit={submit} className="w-full max-w-sm rounded border border-slate-800 bg-slate-900 p-6">
        <div className="mb-5 flex items-center gap-2">
          <img src="/favicon.svg" alt="" className="size-7" />
          <div>
            <div className="text-base font-semibold text-slate-100">Sentinel</div>
            <div className="text-[12px] text-slate-400">Security monitoring &amp; incident response</div>
          </div>
        </div>
        <ErrorBanner error={action.error} />
        <div className="space-y-3">
          <Field label="Username">
            <input className="input w-full" value={username} onChange={(e) => setUsername(e.target.value)} autoComplete="username" autoFocus required />
          </Field>
          <Field label="Password">
            <input type="password" className="input w-full" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" required />
          </Field>
          <button type="submit" className="btn btn-primary w-full justify-center" disabled={action.busy}>
            {action.busy ? "Signing in…" : "Sign in"}
          </button>
        </div>
        <p className="mt-4 text-[12px] text-slate-500">
          Accounts are created by an administrator (<code className="mono">sentinel-server create-user</code>). Repeated failures lock the
          account temporarily.
        </p>
      </form>
    </div>
  );
}
