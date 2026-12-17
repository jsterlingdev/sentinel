import { useMemo, useState } from "react";
import { Link } from "react-router";
import { DataTable, ErrorBanner, PageHeader, Pagination, Panel, SearchInput, Select, Tabs, Time } from "../components/ui";
import { useApi, useDemoFilter, usePaged } from "../lib/hooks";
import type { Connection, ConnectionHistory, Endpoint, Listening, Page } from "../lib/types";
import { ConnectionGrid, ListeningGrid } from "./EndpointDetail";

type Tab = "listening" | "connections" | "history";

/** Hostname lookup so network tables can show names instead of agent UUIDs. */
export function useHostnames(): (id: string) => React.ReactNode {
  const demo = useDemoFilter();
  const endpoints = useApi<Page<Endpoint>>("/endpoints", { demo, page_size: 200 });
  const names = useMemo(() => new Map((endpoints.data?.items ?? []).map((e) => [e.id, e.hostname])), [endpoints.data]);
  return (id: string) => (
    <Link to={`/endpoints/${id}`} className="hover:text-sky-300" onClick={(e) => e.stopPropagation()}>
      {names.get(id) ?? id.slice(0, 8)}
    </Link>
  );
}

export function NetworkPage() {
  const [tab, setTab] = useState<Tab>("listening");
  return (
    <div>
      <PageHeader
        title="Network"
        subtitle="Sockets observed by agents on their own hosts. Sentinel never scans other machines."
      />
      <Tabs
        active={tab}
        onChange={setTab}
        tabs={[
          ["listening", "Listening ports"],
          ["connections", "Active connections"],
          ["history", "Destination history"],
        ]}
      />
      {tab === "listening" && <ListeningTab />}
      {tab === "connections" && <ConnectionsTab />}
      {tab === "history" && <HistoryTab />}
    </div>
  );
}

function ListeningTab() {
  const demo = useDemoFilter();
  const host = useHostnames();
  const { filters, setFilter, page, setPage, pageSize } = usePaged({ active_only: "true" }, 100);
  const rows = useApi<Page<Listening>>("/network/listening", { ...filters, demo, page, page_size: pageSize });
  return (
    <Panel bodyClassName="">
      <div className="flex flex-wrap items-center gap-2 border-b border-slate-800 p-2">
        <Select label="Active" value={filters.active_only} onChange={(v) => setFilter("active_only", v)} options={[["true", "Currently listening"], ["false", "Include closed"]]} />
        <span className="text-slate-500">Highlighted rows are not in the endpoint's learned baseline.</span>
      </div>
      <ErrorBanner error={rows.error} />
      <ListeningGrid rows={rows.data?.items} loading={rows.loading} reload={rows.reload} showHost={host} />
      {rows.data && <Pagination page={page} pageSize={pageSize} total={rows.data.total} onPage={setPage} />}
    </Panel>
  );
}

function ConnectionsTab() {
  const demo = useDemoFilter();
  const host = useHostnames();
  const { filters, setFilter, page, setPage, pageSize } = usePaged({ q: "" }, 100);
  const rows = useApi<Page<Connection>>("/network/connections", { ...filters, demo, page, page_size: pageSize });
  return (
    <Panel bodyClassName="">
      <div className="flex gap-2 border-b border-slate-800 p-2">
        <SearchInput value={filters.q} onChange={(v) => setFilter("q", v)} placeholder="Remote address or process…" />
      </div>
      <ErrorBanner error={rows.error} />
      <ConnectionGrid rows={rows.data?.items} loading={rows.loading} showHost={host} />
      {rows.data && <Pagination page={page} pageSize={pageSize} total={rows.data.total} onPage={setPage} />}
    </Panel>
  );
}

function HistoryTab() {
  const demo = useDemoFilter();
  const host = useHostnames();
  const { filters, setFilter, page, setPage, pageSize } = usePaged({ q: "" }, 100);
  const rows = useApi<Page<ConnectionHistory>>("/network/history", { ...filters, demo, page, page_size: pageSize });
  return (
    <Panel bodyClassName="">
      <div className="flex items-center gap-2 border-b border-slate-800 p-2">
        <SearchInput value={filters.q} onChange={(v) => setFilter("q", v)} placeholder="Remote address or process…" />
        <span className="text-slate-500">Every distinct (destination, port, process) seen per endpoint — the baseline for "new destination" detection.</span>
      </div>
      <ErrorBanner error={rows.error} />
      <DataTable
        rows={rows.data?.items}
        loading={rows.loading}
        rowKey={(h) => `${h.endpoint_id}-${h.protocol}-${h.remote_address}-${h.remote_port}-${h.process_name}`}
        empty="No outbound destinations recorded."
        columns={[
          { header: "Endpoint", cell: (h) => host(h.endpoint_id) },
          { header: "Proto", cell: (h) => h.protocol.toUpperCase() },
          { header: "Destination", cell: (h) => <span className="mono">{h.remote_address}:{h.remote_port}</span> },
          { header: "Process", cell: (h) => h.process_name || "—" },
          { header: "Times seen", cell: (h) => h.times_seen, className: "text-right tabular-nums" },
          { header: "First seen", cell: (h) => <Time iso={h.first_seen_at} /> },
          { header: "Last seen", cell: (h) => <Time iso={h.last_seen_at} /> },
        ]}
      />
      {rows.data && <Pagination page={page} pageSize={pageSize} total={rows.data.total} onPage={setPage} />}
    </Panel>
  );
}
