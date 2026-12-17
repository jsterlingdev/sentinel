import { useContext, useState } from "react";
import { NavLink, Outlet } from "react-router";
import { api } from "../lib/api";
import { useAuth } from "../lib/auth";
import { DemoFilterContext, useAction, useApi } from "../lib/hooks";
import { useLive } from "../lib/live";
import type { DemoFilter, Overview } from "../lib/types";
import { cx, ErrorBanner, Field, Modal } from "./ui";

interface NavItem {
  to: string;
  label: string;
  permission?: string;
  badge?: (o: Overview) => number;
}

const NAV: [string, NavItem[]][] = [
  [
    "Monitor",
    [
      { to: "/", label: "Overview" },
      { to: "/events", label: "Live events" },
      { to: "/endpoints", label: "Endpoints" },
      { to: "/network", label: "Network" },
      { to: "/fim", label: "File integrity" },
    ],
  ],
  [
    "Respond",
    [
      { to: "/alerts", label: "Alerts", badge: (o) => o.active_alerts.critical + o.active_alerts.high },
      { to: "/incidents", label: "Incidents", badge: (o) => o.open_incidents },
      { to: "/automation", label: "Automation", badge: (o) => o.pending_approvals },
      { to: "/reports", label: "Reports" },
      { to: "/assistant", label: "Assistant" },
    ],
  ],
  [
    "Configure",
    [
      { to: "/rules", label: "Detection rules" },
      { to: "/audit", label: "Audit log", permission: "audit:read" },
      { to: "/settings", label: "Settings" },
    ],
  ],
];

const DEMO_OPTIONS: [DemoFilter, string][] = [
  ["all", "All data"],
  ["real", "Real only"],
  ["demo", "Demo only"],
];

export function Layout() {
  const { user, logout, can } = useAuth();
  const { connected } = useLive();
  const { demo, setDemo } = useContext(DemoFilterContext);
  const overview = useApi<Overview>("/overview", { demo });
  const [pwOpen, setPwOpen] = useState(false);

  return (
    <div className="flex h-full">
      <aside className="flex w-52 shrink-0 flex-col border-r border-slate-800 bg-slate-950">
        <div className="flex items-center gap-2 border-b border-slate-800 px-3 py-3">
          <img src="/favicon.svg" alt="" className="size-5" />
          <span className="font-semibold tracking-wide text-slate-100">Sentinel</span>
        </div>
        <nav className="flex-1 overflow-y-auto py-2">
          {NAV.map(([section, items]) => (
            <div key={section} className="mb-2">
              <div className="px-3 py-1 text-[10px] font-semibold tracking-widest text-slate-500 uppercase">
                {section}
              </div>
              {items
                .filter((item) => !item.permission || can(item.permission))
                .map((item) => {
                  const count = overview.data && item.badge ? item.badge(overview.data) : 0;
                  return (
                    <NavLink
                      key={item.to}
                      to={item.to}
                      end={item.to === "/"}
                      className={({ isActive }) =>
                        cx(
                          "flex items-center justify-between border-l-2 px-3 py-1.5",
                          isActive
                            ? "border-sky-500 bg-slate-900 text-slate-100"
                            : "border-transparent text-slate-400 hover:bg-slate-900 hover:text-slate-200",
                        )
                      }
                    >
                      {item.label}
                      {count > 0 && (
                        <span className="rounded-sm bg-red-900/70 px-1.5 text-[11px] text-red-100 tabular-nums">
                          {count}
                        </span>
                      )}
                    </NavLink>
                  );
                })}
            </div>
          ))}
        </nav>
        <div className="border-t border-slate-800 px-3 py-2 text-[11px] text-slate-500">
          v0.1.0 · <a href="/api/docs" className="hover:text-slate-300">API docs</a>
        </div>
      </aside>

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="flex h-11 shrink-0 items-center justify-between gap-3 border-b border-slate-800 bg-slate-950 px-4">
          <div className="flex items-center gap-3">
            <div className="flex overflow-hidden rounded border border-slate-700" role="group" aria-label="Data source filter">
              {DEMO_OPTIONS.map(([value, label]) => (
                <button
                  key={value}
                  onClick={() => setDemo(value)}
                  className={cx(
                    "px-2.5 py-1 text-[12px]",
                    demo === value ? "bg-slate-700 text-slate-100" : "text-slate-400 hover:bg-slate-800",
                  )}
                >
                  {label}
                </button>
              ))}
            </div>
            {overview.data?.demo_data_present && demo !== "real" && (
              <span className="text-[12px] text-fuchsia-300">Demo lab data loaded (synthetic)</span>
            )}
          </div>
          <div className="flex items-center gap-4 text-[12px]">
            <span className="flex items-center gap-1.5 text-slate-400" title="Real-time WebSocket feed">
              <span className={cx("size-2 rounded-full", connected ? "bg-emerald-400" : "bg-slate-600")} />
              {connected ? "Live" : "Offline"}
            </span>
            <span className="text-slate-300">
              {user?.username} <span className="text-slate-500">({user?.role})</span>
            </span>
            <button className="text-slate-400 hover:text-slate-100" onClick={() => setPwOpen(true)}>
              Password
            </button>
            <button className="text-slate-400 hover:text-slate-100" onClick={logout}>
              Sign out
            </button>
          </div>
        </header>
        <main className="min-h-0 flex-1 overflow-y-auto p-4">
          <Outlet />
        </main>
      </div>
      {pwOpen && <ChangePassword onClose={() => setPwOpen(false)} />}
    </div>
  );
}

function ChangePassword({ onClose }: { onClose: () => void }) {
  const { logout } = useAuth();
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const action = useAction();
  const submit = async () => {
    const ok = await action.run(async () => {
      await api("/auth/change-password", { method: "POST", body: { current_password: current, new_password: next } });
      return true;
    });
    if (ok) {
      onClose();
      logout(); // existing tokens are revoked server-side; sign in again
    }
  };
  return (
    <Modal
      title="Change password"
      onClose={onClose}
      footer={
        <>
          <button className="btn" onClick={onClose}>
            Cancel
          </button>
          <button className="btn btn-primary" disabled={action.busy || !current || next.length < 12} onClick={submit}>
            Change password
          </button>
        </>
      }
    >
      <ErrorBanner error={action.error} />
      <Field label="Current password">
        <input type="password" className="input w-full" value={current} onChange={(e) => setCurrent(e.target.value)} autoComplete="current-password" />
      </Field>
      <Field label="New password" hint="At least 12 characters with three of: lowercase, uppercase, digit, symbol. Other sessions are signed out.">
        <input type="password" className="input w-full" value={next} onChange={(e) => setNext(e.target.value)} autoComplete="new-password" />
      </Field>
    </Modal>
  );
}
