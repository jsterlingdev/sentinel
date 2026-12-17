import { useState } from "react";
import { DataTable, DemoTag, ErrorBanner, PageHeader, Pagination, Panel, SearchInput, StatusBadge, Tabs, Time } from "../components/ui";
import { formatBytes, shortHash } from "../lib/format";
import { useApi, useDemoFilter, usePaged } from "../lib/hooks";
import { useLiveRefresh } from "../lib/live";
import type { FimEvent, FimFile, Page } from "../lib/types";
import { useHostnames } from "./Network";

export function FimPage() {
  const [tab, setTab] = useState<"events" | "files">("events");
  return (
    <div>
      <PageHeader
        title="File integrity monitoring"
        subtitle="SHA-256 baselines of explicitly configured directories. Agents never read files outside their configured paths."
      />
      <Tabs active={tab} onChange={setTab} tabs={[["events", "Change history"], ["files", "Monitored files"]]} />
      {tab === "events" ? <EventsTab /> : <FilesTab />}
    </div>
  );
}

function EventsTab() {
  const demo = useDemoFilter();
  const host = useHostnames();
  const { filters, setFilter, page, setPage, pageSize } = usePaged({ path: "" }, 50);
  const rows = useApi<Page<FimEvent>>("/fim/events", { ...filters, demo, page, page_size: pageSize });
  useLiveRefresh(["alert."], rows.reload);
  return (
    <Panel bodyClassName="">
      <div className="flex gap-2 border-b border-slate-800 p-2">
        <SearchInput value={filters.path} onChange={(v) => setFilter("path", v)} placeholder="Path contains…" className="w-80" />
      </div>
      <ErrorBanner error={rows.error} />
      <DataTable
        rows={rows.data?.items}
        loading={rows.loading}
        rowKey={(e) => e.id}
        empty="No file changes detected."
        columns={[
          { header: "Detected", cell: (e) => <Time iso={e.detected_at} relative={false} /> },
          { header: "Endpoint", cell: (e) => host(e.endpoint_id) },
          { header: "Change", cell: (e) => <StatusBadge status={e.change_type} /> },
          { header: "Path", cell: (e) => <><span className="mono break-all">{e.path}</span><DemoTag show={e.is_demo} /></> },
          { header: "Old SHA-256", cell: (e) => <span className="mono text-slate-500" title={e.old_sha256 ?? ""}>{shortHash(e.old_sha256)}</span> },
          { header: "New SHA-256", cell: (e) => <span className="mono" title={e.new_sha256 ?? ""}>{shortHash(e.new_sha256)}</span> },
          { header: "Size", cell: (e) => formatBytes(e.size_bytes), className: "text-right" },
        ]}
      />
      {rows.data && <Pagination page={page} pageSize={pageSize} total={rows.data.total} onPage={setPage} />}
    </Panel>
  );
}

function FilesTab() {
  const demo = useDemoFilter();
  const host = useHostnames();
  const { filters, setFilter, page, setPage, pageSize } = usePaged({ q: "" }, 100);
  const rows = useApi<Page<FimFile>>("/fim/files", { ...filters, demo, page, page_size: pageSize });
  return (
    <Panel bodyClassName="">
      <div className="flex gap-2 border-b border-slate-800 p-2">
        <SearchInput value={filters.q} onChange={(v) => setFilter("q", v)} placeholder="Path contains…" className="w-80" />
      </div>
      <ErrorBanner error={rows.error} />
      <DataTable
        rows={rows.data?.items}
        loading={rows.loading}
        rowKey={(f) => `${f.endpoint_id}-${f.path}`}
        empty="No monitored files. Configure [fim] paths in the agent config and create a baseline."
        columns={[
          { header: "Endpoint", cell: (f) => host(f.endpoint_id) },
          { header: "Path", cell: (f) => <span className="mono break-all">{f.path}</span> },
          { header: "Status", cell: (f) => <StatusBadge status={f.status} /> },
          { header: "Current SHA-256", cell: (f) => <span className="mono" title={f.sha256 ?? ""}>{shortHash(f.sha256)}</span> },
          { header: "Size", cell: (f) => formatBytes(f.size_bytes), className: "text-right" },
          { header: "Changes", cell: (f) => f.change_count, className: "text-right tabular-nums" },
          { header: "Last change", cell: (f) => <Time iso={f.last_changed_at} /> },
        ]}
      />
      {rows.data && <Pagination page={page} pageSize={pageSize} total={rows.data.total} onPage={setPage} />}
    </Panel>
  );
}
