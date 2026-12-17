import { useMemo, useState } from "react";
import { Link, useNavigate, useParams } from "react-router";
import { LineChart, UsageBar } from "../components/charts";
import {
  DataTable,
  DemoTag,
  ErrorBanner,
  KeyValue,
  Loading,
  Notice,
  PageHeader,
  Panel,
  SearchInput,
  Select,
  SeverityBadge,
  StatusBadge,
  Tabs,
  Time,
} from "../components/ui";
import { api } from "../lib/api";
import { useAuth } from "../lib/auth";
import { formatBytes, formatDateTime, formatDuration, shortHash } from "../lib/format";
import { useAction, useApi } from "../lib/hooks";
import { useLiveRefresh } from "../lib/live";
import type { Alert, Connection, Endpoint, FimFile, Listening, Metric, Page, Process, Service, Software } from "../lib/types";

type Tab = "alerts" | "processes" | "services" | "software" | "listening" | "connections" | "fim";

export function EndpointDetailPage() {
  const { id = "" } = useParams();
  const { can } = useAuth();
  const endpoint = useApi<Endpoint>(`/endpoints/${id}`);
  const [hours, setHours] = useState("24");
  const metrics = useApi<Metric[]>(`/endpoints/${id}/metrics`, { hours });
  const [tab, setTab] = useState<Tab>("alerts");
  const action = useAction();
  useLiveRefresh(["endpoint.", "alert."], () => {
    endpoint.reload();
    metrics.reload();
  });

  const chart = useMemo(() => {
    const rows = metrics.data ?? [];
    return {
      labels: rows.map((m) => new Date(m.collected_at).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })),
      series: [
        { label: "CPU", color: "#38bdf8", values: rows.map((m) => m.cpu_percent) },
        { label: "Memory", color: "#a78bfa", values: rows.map((m) => m.memory_percent) },
        { label: "Disk (max)", color: "#fbbf24", values: rows.map((m) => m.disk_max_percent) },
      ],
    };
  }, [metrics.data]);

  if (!endpoint.data) return endpoint.error ? <ErrorBanner error={endpoint.error} /> : <Loading />;
  const ep = endpoint.data;
  const m = ep.latest_metrics;

  const revoke = async () => {
    if (!window.confirm(`Revoke the agent key for ${ep.hostname}? The agent will stop being able to upload and must be re-enrolled.`)) return;
    await action.run(() => api(`/endpoints/${ep.id}/revoke`, { method: "POST" }));
    endpoint.reload();
  };

  return (
    <div className="space-y-3">
      <PageHeader
        title={ep.hostname}
        subtitle={<Link to="/endpoints" className="text-sky-400">← All endpoints</Link>}
        actions={can("endpoint:manage") && !ep.revoked && <button className="btn btn-danger" disabled={action.busy} onClick={revoke}>Revoke agent</button>}
      />
      <ErrorBanner error={action.error} />
      {ep.is_demo && <Notice tone="demo">Simulated endpoint from the demo lab. No real host is behind this record.</Notice>}
      {ep.collector_errors.length > 0 && (
        <Notice tone="warn">
          Collector warnings from the agent: {ep.collector_errors.join("; ")}
        </Notice>
      )}
      <div className="grid gap-3 xl:grid-cols-3">
        <Panel title="Host">
          <KeyValue
            rows={[
              ["Status", <><StatusBadge status={ep.status} /><DemoTag show={ep.is_demo} /></>],
              ["Operating system", `${ep.os_name} ${ep.os_version}`],
              ["Architecture", ep.architecture || "—"],
              ["IP addresses", <span key="ip" className="mono">{ep.ip_addresses.join(", ") || "—"}</span>],
              ["Agent", <span key="a" className="mono">{ep.agent_version} · {ep.id.slice(0, 8)}</span>],
              ["Enrolled", formatDateTime(ep.enrolled_at)],
              ["Last seen", <Time key="ls" iso={ep.last_seen_at} />],
              ["Boot time", formatDateTime(ep.boot_time)],
              ["Uptime", formatDuration(m?.uptime_seconds)],
            ]}
          />
        </Panel>
        <Panel title="Current health">
          <KeyValue
            rows={[
              ["CPU", <UsageBar key="c" value={m?.cpu_percent} />],
              ["Memory", <span key="m" className="flex items-center gap-2"><UsageBar value={m?.memory_percent} /><span className="text-slate-500">of {formatBytes(m?.memory_total_bytes)}</span></span>],
              ["Processes", m?.process_count ?? "—"],
              ...(m?.disks ?? []).slice(0, 6).map((d): [string, React.ReactNode] => [
                d.mountpoint,
                <span key={d.mountpoint} className="flex items-center gap-2"><UsageBar value={d.percent} /><span className="text-slate-500">{formatBytes(d.used_bytes)} / {formatBytes(d.total_bytes)}</span></span>,
              ]),
            ]}
          />
        </Panel>
        <Panel title="File integrity">
          <KeyValue
            rows={[
              ["Files tracked", ep.fim_summary?.files_tracked ?? "—"],
              ["Baseline", formatDateTime(ep.fim_summary?.baseline_created_at ?? null)],
              ["Monitored paths", <span key="p" className="mono">{ep.fim_summary?.monitored_paths?.join(", ") || "none configured"}</span>],
            ]}
          />
        </Panel>
      </div>
      <Panel title="Resource usage" actions={<Select label="Window" value={hours} onChange={setHours} options={[["6", "6 hours"], ["24", "24 hours"], ["72", "3 days"], ["168", "7 days"]]} className="h-6" />}>
        {metrics.data && metrics.data.length > 1 ? <LineChart labels={chart.labels} series={chart.series} /> : <p className="text-slate-500">Not enough samples in this window.</p>}
      </Panel>
      <Panel bodyClassName="p-3">
        <Tabs
          active={tab}
          onChange={setTab}
          tabs={[
            ["alerts", "Alerts"],
            ["processes", "Processes"],
            ["listening", "Listening ports"],
            ["connections", "Connections"],
            ["services", "Services"],
            ["software", "Software"],
            ["fim", "Monitored files"],
          ]}
        />
        {tab === "alerts" && <EndpointAlerts endpointId={ep.id} />}
        {tab === "processes" && <ProcessTable endpointId={ep.id} />}
        {tab === "listening" && <ListeningTable endpointId={ep.id} />}
        {tab === "connections" && <ConnectionTable endpointId={ep.id} />}
        {tab === "services" && <ServiceTable endpointId={ep.id} />}
        {tab === "software" && <SoftwareTable endpointId={ep.id} />}
        {tab === "fim" && <FimFiles endpointId={ep.id} />}
      </Panel>
    </div>
  );
}

function useFilter<T>(rows: T[] | undefined, q: string, text: (row: T) => string): T[] | undefined {
  return useMemo(() => {
    if (!rows || !q) return rows;
    const needle = q.toLowerCase();
    return rows.filter((r) => text(r).toLowerCase().includes(needle));
  }, [rows, q, text]);
}

function EndpointAlerts({ endpointId }: { endpointId: string }) {
  const navigate = useNavigate();
  const alerts = useApi<Page<Alert>>("/alerts", { endpoint_id: endpointId, page_size: 100 });
  return (
    <DataTable
      rows={alerts.data?.items}
      loading={alerts.loading}
      rowKey={(a) => a.id}
      onRowClick={(a) => navigate(`/alerts/${a.id}`)}
      empty="No alerts for this endpoint."
      columns={[
        { header: "Severity", cell: (a) => <SeverityBadge severity={a.severity} /> },
        { header: "Alert", cell: (a) => a.title },
        { header: "Status", cell: (a) => <StatusBadge status={a.status} /> },
        { header: "Last seen", cell: (a) => <Time iso={a.last_seen_at} /> },
      ]}
    />
  );
}

const processText = (p: Process) => `${p.name} ${p.exe} ${p.cmdline} ${p.username} ${p.pid}`;
function ProcessTable({ endpointId }: { endpointId: string }) {
  const [q, setQ] = useState("");
  const procs = useApi<Process[]>(`/endpoints/${endpointId}/processes`);
  const rows = useFilter(procs.data, q, processText);
  return (
    <>
      <div className="mb-2 flex items-center gap-2">
        <SearchInput value={q} onChange={setQ} placeholder="Filter name, path, command line, user…" className="w-80" />
        <span className="text-slate-500">{rows?.length ?? 0} processes (latest snapshot)</span>
      </div>
      <DataTable
        rows={rows}
        loading={procs.loading}
        rowKey={(p) => p.pid}
        columns={[
          { header: "PID", cell: (p) => <span className="mono">{p.pid}</span> },
          { header: "PPID", cell: (p) => <span className="mono text-slate-500">{p.ppid ?? "—"}</span> },
          { header: "Name", cell: (p) => p.name },
          { header: "User", cell: (p) => p.username || "—" },
          { header: "Mem", cell: (p) => `${p.memory_percent.toFixed(1)}%`, className: "text-right tabular-nums" },
          { header: "Command line", cell: (p) => <span className="mono break-all text-slate-400">{p.cmdline || p.exe}</span> },
        ]}
      />
    </>
  );
}

function ListeningTable({ endpointId }: { endpointId: string }) {
  const rows = useApi<Page<Listening>>("/network/listening", { endpoint_id: endpointId, page_size: 200 });
  return <ListeningGrid rows={rows.data?.items} loading={rows.loading} reload={rows.reload} />;
}

export function ListeningGrid({ rows, loading, reload, showHost }: { rows: Listening[] | undefined; loading: boolean; reload: () => void; showHost?: (id: string) => React.ReactNode }) {
  const { can } = useAuth();
  const action = useAction();
  const approve = async (l: Listening) => {
    await action.run(() => api(`/network/listening/${l.id}/approve`, { method: "POST" }));
    reload();
  };
  return (
    <>
      <ErrorBanner error={action.error} />
      <DataTable
        rows={rows}
        loading={loading}
        rowKey={(l) => l.id}
        empty="No listening sockets recorded."
        rowClassName={(l) => (!l.in_baseline && l.is_active ? "bg-amber-950/20" : undefined)}
        columns={[
          ...(showHost ? [{ header: "Endpoint", cell: (l: Listening) => showHost(l.endpoint_id) }] : []),
          { header: "Proto", cell: (l) => l.protocol.toUpperCase() },
          { header: "Address", cell: (l) => <span className="mono">{l.address}:{l.port}</span> },
          { header: "Process", cell: (l) => <>{l.process_name || "—"} {l.pid && <span className="text-slate-500">({l.pid})</span>}</> },
          { header: "Baseline", cell: (l) => (l.in_baseline ? <span className="text-slate-400">known</span> : <span className="text-amber-200">new</span>) },
          { header: "Active", cell: (l) => (l.is_active ? "yes" : <span className="text-slate-500">closed</span>) },
          { header: "First seen", cell: (l) => <Time iso={l.first_seen_at} /> },
          { header: "Last seen", cell: (l) => <Time iso={l.last_seen_at} /> },
          {
            header: "",
            cell: (l) =>
              !l.in_baseline && can("alert:triage") ? (
                <button className="btn btn-sm" disabled={action.busy} onClick={() => approve(l)} title="Add to this endpoint's baseline">
                  Approve
                </button>
              ) : null,
          },
        ]}
      />
    </>
  );
}

function ConnectionTable({ endpointId }: { endpointId: string }) {
  const conns = useApi<Page<Connection>>("/network/connections", { endpoint_id: endpointId, page_size: 200 });
  return <ConnectionGrid rows={conns.data?.items} loading={conns.loading} />;
}

export function ConnectionGrid({ rows, loading, showHost }: { rows: Connection[] | undefined; loading: boolean; showHost?: (id: string) => React.ReactNode }) {
  return (
    <DataTable
      rows={rows}
      loading={loading}
      rowKey={(c) => `${c.endpoint_id}-${c.protocol}-${c.local_address}-${c.local_port}-${c.remote_address}-${c.remote_port}-${c.pid}`}
      empty="No active connections in the latest snapshot."
      columns={[
        ...(showHost ? [{ header: "Endpoint", cell: (c: Connection) => showHost(c.endpoint_id) }] : []),
        { header: "Proto", cell: (c) => c.protocol.toUpperCase() },
        { header: "Local", cell: (c) => <span className="mono">{c.local_address}:{c.local_port}</span> },
        { header: "Remote", cell: (c) => <span className="mono">{c.remote_address ? `${c.remote_address}:${c.remote_port}` : "—"}</span> },
        { header: "State", cell: (c) => c.status || "—" },
        { header: "Process", cell: (c) => <>{c.process_name || "—"} {c.pid && <span className="text-slate-500">({c.pid})</span>}</> },
        { header: "Observed", cell: (c) => <Time iso={c.observed_at} /> },
      ]}
    />
  );
}

const serviceText = (s: Service) => `${s.name} ${s.display_name} ${s.status}`;
function ServiceTable({ endpointId }: { endpointId: string }) {
  const [q, setQ] = useState("");
  const services = useApi<Service[]>(`/endpoints/${endpointId}/services`);
  const rows = useFilter(services.data, q, serviceText);
  return (
    <>
      <div className="mb-2"><SearchInput value={q} onChange={setQ} placeholder="Filter services…" /></div>
      <DataTable
        rows={rows}
        loading={services.loading}
        rowKey={(s) => s.name}
        columns={[
          { header: "Name", cell: (s) => <span className="mono">{s.name}</span> },
          { header: "Display name", cell: (s) => s.display_name },
          { header: "Status", cell: (s) => <span className={s.status === "running" ? "text-emerald-300" : "text-slate-400"}>{s.status}</span> },
          { header: "Start type", cell: (s) => s.start_type || "—" },
        ]}
      />
    </>
  );
}

const softwareText = (s: Software) => `${s.name} ${s.version} ${s.publisher}`;
function SoftwareTable({ endpointId }: { endpointId: string }) {
  const [q, setQ] = useState("");
  const software = useApi<Software[]>(`/endpoints/${endpointId}/software`);
  const rows = useFilter(software.data, q, softwareText);
  return (
    <>
      <div className="mb-2"><SearchInput value={q} onChange={setQ} placeholder="Filter installed software…" /></div>
      <DataTable
        rows={rows}
        loading={software.loading}
        rowKey={(s) => `${s.name}-${s.version}`}
        columns={[
          { header: "Name", cell: (s) => s.name },
          { header: "Version", cell: (s) => <span className="mono">{s.version || "—"}</span> },
          { header: "Publisher", cell: (s) => s.publisher || "—" },
        ]}
      />
    </>
  );
}

function FimFiles({ endpointId }: { endpointId: string }) {
  const files = useApi<Page<FimFile>>("/fim/files", { endpoint_id: endpointId, page_size: 200 });
  return (
    <DataTable
      rows={files.data?.items}
      loading={files.loading}
      rowKey={(f) => f.path}
      empty="No files are monitored on this endpoint."
      columns={[
        { header: "Path", cell: (f) => <span className="mono break-all">{f.path}</span> },
        { header: "Status", cell: (f) => <StatusBadge status={f.last_change || f.status} /> },
        { header: "SHA-256", cell: (f) => <span className="mono" title={f.sha256 ?? ""}>{shortHash(f.sha256)}</span> },
        { header: "Size", cell: (f) => formatBytes(f.size_bytes), className: "text-right" },
        { header: "Changes", cell: (f) => f.change_count, className: "text-right tabular-nums" },
        { header: "Last change", cell: (f) => <Time iso={f.last_changed_at} /> },
      ]}
    />
  );
}
