import { useNavigate } from "react-router";
import { UsageBar } from "../components/charts";
import { DataTable, DemoTag, ErrorBanner, PageHeader, Pagination, Panel, SearchInput, Select, StatusBadge, Time } from "../components/ui";
import { useApi, useDemoFilter, usePaged } from "../lib/hooks";
import { useLiveRefresh } from "../lib/live";
import type { Endpoint, Page } from "../lib/types";

export function EndpointsPage() {
  const demo = useDemoFilter();
  const navigate = useNavigate();
  const { filters, setFilter, page, setPage, pageSize } = usePaged({ q: "", os_family: "" }, 50);
  const endpoints = useApi<Page<Endpoint>>("/endpoints", { ...filters, demo, page, page_size: pageSize });
  useLiveRefresh(["endpoint.", "alert."], endpoints.reload, 2000);

  return (
    <div>
      <PageHeader title="Endpoints" subtitle="Enrolled agents and their most recent health telemetry." />
      <Panel bodyClassName="">
        <div className="flex flex-wrap gap-2 border-b border-slate-800 p-2">
          <SearchInput value={filters.q} onChange={(v) => setFilter("q", v)} placeholder="Hostname or IP…" />
          <Select label="OS" value={filters.os_family} onChange={(v) => setFilter("os_family", v)} options={[["", "Any OS"], "windows", "linux", "darwin"]} />
        </div>
        <ErrorBanner error={endpoints.error} />
        <DataTable
          rows={endpoints.data?.items}
          loading={endpoints.loading}
          rowKey={(e) => e.id}
          onRowClick={(e) => navigate(`/endpoints/${e.id}`)}
          empty="No endpoints enrolled. Create an enrollment token under Settings."
          columns={[
            { header: "Status", cell: (e) => <StatusBadge status={e.status} /> },
            { header: "Hostname", cell: (e) => <><span className="font-medium text-slate-100">{e.hostname}</span><DemoTag show={e.is_demo} /></> },
            { header: "OS", cell: (e) => <span title={e.os_version}>{e.os_name || e.os_family}</span> },
            { header: "IP addresses", cell: (e) => <span className="mono">{e.ip_addresses.slice(0, 2).join(", ") || "—"}</span> },
            { header: "CPU", cell: (e) => <UsageBar value={e.latest_metrics?.cpu_percent} /> },
            { header: "Memory", cell: (e) => <UsageBar value={e.latest_metrics?.memory_percent} /> },
            {
              header: "Disk (max)",
              cell: (e) => <UsageBar value={e.latest_metrics?.disks?.length ? Math.max(...e.latest_metrics.disks.map((d) => d.percent)) : null} />,
            },
            { header: "Open alerts", cell: (e) => (e.open_alerts ? <span className="text-red-300">{e.open_alerts}</span> : "0"), className: "text-right tabular-nums" },
            { header: "Agent", cell: (e) => <span className="mono text-slate-400">{e.agent_version}</span> },
            { header: "Last seen", cell: (e) => <Time iso={e.last_seen_at} /> },
          ]}
        />
        {endpoints.data && <Pagination page={page} pageSize={pageSize} total={endpoints.data.total} onPage={setPage} />}
      </Panel>
    </div>
  );
}
