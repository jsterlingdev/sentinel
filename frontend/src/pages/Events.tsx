import { useState } from "react";
import { Link } from "react-router";
import {
  DataTable,
  DemoTag,
  ErrorBanner,
  JsonView,
  Modal,
  PageHeader,
  Pagination,
  Panel,
  SearchInput,
  Select,
  SeverityBadge,
  Time,
} from "../components/ui";
import { humanize } from "../lib/format";
import { useApi, useDemoFilter, usePaged } from "../lib/hooks";
import { useLive, useLiveRefresh } from "../lib/live";
import type { LiveMessage, Page, SecurityEvent, Severity } from "../lib/types";

function describe(msg: LiveMessage): { text: string; link?: string; severity?: Severity } {
  const d = msg.data as Record<string, unknown>;
  const severity = typeof d.severity === "string" ? (d.severity as Severity) : undefined;
  if (msg.type.startsWith("alert.")) {
    return { text: `${String(d.title ?? "Alert")} — ${String(d.hostname ?? "")}`, link: `/alerts/${String(d.id)}`, severity };
  }
  if (msg.type.startsWith("incident.")) {
    return { text: `INC-${String(d.id)} ${String(d.title ?? "")} (${String(d.status ?? "")})`, link: `/incidents/${String(d.id)}`, severity };
  }
  if (msg.type === "endpoint.heartbeat") {
    const cpu = typeof d.cpu === "number" ? ` · CPU ${d.cpu.toFixed(0)}%` : "";
    return { text: `${String(d.hostname ?? "endpoint")} reported telemetry${cpu}`, link: `/endpoints/${String(d.id)}` };
  }
  if (msg.type.startsWith("endpoint.")) {
    return { text: `${String(d.hostname ?? d.id ?? "endpoint")}`, link: d.id ? `/endpoints/${String(d.id)}` : undefined };
  }
  if (msg.type === "automation.run") {
    return { text: `${String(d.workflow)} → ${String(d.status)}${d.dry_run ? " (dry run)" : ""}`, link: "/automation" };
  }
  return { text: JSON.stringify(d).slice(0, 160) };
}

export function EventsPage() {
  const demo = useDemoFilter();
  const { messages, connected } = useLive();
  const { filters, setFilter, page, setPage, pageSize } = usePaged({ category: "", severity: "", q: "" }, 50);
  const events = useApi<Page<SecurityEvent>>("/events", { ...filters, demo, page, page_size: pageSize });
  const [selected, setSelected] = useState<SecurityEvent | null>(null);
  const [showHeartbeats, setShowHeartbeats] = useState(false);
  const feed = showHeartbeats ? messages : messages.filter((m) => m.type !== "endpoint.heartbeat");
  useLiveRefresh(["alert.", "endpoint.heartbeat"], () => page === 1 && events.reload(), 3000);

  return (
    <div className="space-y-3">
      <PageHeader title="Live events" subtitle="Real-time detection feed and the normalized security event history reported by agents." />
      <Panel
        title="Real-time feed"
        actions={
          <>
            <label className="flex items-center gap-1 text-[12px] text-slate-400">
              <input type="checkbox" checked={showHeartbeats} onChange={(e) => setShowHeartbeats(e.target.checked)} /> agent heartbeats
            </label>
            <span className={connected ? "text-[12px] text-emerald-300" : "text-[12px] text-slate-500"}>{connected ? "connected" : "disconnected — retrying"}</span>
          </>
        }
        bodyClassName="max-h-64 overflow-y-auto"
      >
        {feed.length === 0 ? (
          <p className="px-3 py-4 text-slate-500">Waiting for alerts, incident updates and enrollments. Messages appear here as they are committed.</p>
        ) : (
          <table className="w-full">
            <tbody>
              {feed.map((m, i) => {
                const info = describe(m);
                return (
                  <tr key={`${m.receivedAt}-${i}`} className="border-b border-slate-800/70">
                    <td className="w-24 px-2 py-1 whitespace-nowrap text-slate-500 tabular-nums">{new Date(m.receivedAt).toLocaleTimeString()}</td>
                    <td className="w-36 px-2 py-1"><span className="mono text-slate-400">{m.type}</span></td>
                    <td className="w-20 px-2 py-1">{info.severity && <SeverityBadge severity={info.severity} />}</td>
                    <td className="px-2 py-1">{info.link ? <Link to={info.link} className="hover:text-sky-300">{info.text}</Link> : info.text}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </Panel>

      <Panel title="Security event history" bodyClassName="">
        <div className="flex flex-wrap gap-2 border-b border-slate-800 p-2">
          <Select label="Category" value={filters.category} onChange={(v) => setFilter("category", v)} options={[["", "All categories"], "auth", "account", "system", "fim", "agent"]} />
          <Select label="Severity" value={filters.severity} onChange={(v) => setFilter("severity", v)} options={[["", "Any severity"], "critical", "high", "medium", "low", "info"]} />
          <SearchInput value={filters.q} onChange={(v) => setFilter("q", v)} placeholder="User, IP or message…" />
          <button className="btn" onClick={events.reload}>Refresh</button>
        </div>
        <ErrorBanner error={events.error} />
        <DataTable
          rows={events.data?.items}
          loading={events.loading}
          rowKey={(e) => e.id}
          onRowClick={setSelected}
          empty="No events recorded."
          columns={[
            { header: "Time", cell: (e) => <Time iso={e.occurred_at} relative={false} /> },
            { header: "Severity", cell: (e) => <SeverityBadge severity={e.severity} /> },
            { header: "Type", cell: (e) => <span className="whitespace-nowrap">{humanize(e.event_type)}</span> },
            { header: "User", cell: (e) => <span className="mono">{e.username || "—"}</span> },
            { header: "Source IP", cell: (e) => <span className="mono">{e.source_ip || "—"}</span> },
            { header: "Message", cell: (e) => <>{e.message}<DemoTag show={e.is_demo} /></> },
            { header: "Source", cell: (e) => <span className="text-slate-500">{e.source}</span> },
          ]}
        />
        {events.data && <Pagination page={page} pageSize={pageSize} total={events.data.total} onPage={setPage} />}
      </Panel>
      {selected && (
        <Modal title={`Event #${selected.id}`} onClose={() => setSelected(null)} wide>
          <p className="text-slate-400">Raw fields as reported by the agent (untrusted input).</p>
          <JsonView value={selected} />
          {selected.endpoint_id && <Link className="text-sky-400" to={`/endpoints/${selected.endpoint_id}`}>Open endpoint →</Link>}
        </Modal>
      )}
    </div>
  );
}
