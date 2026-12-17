import { useState } from "react";
import { DataTable, ErrorBanner, JsonView, Modal, PageHeader, Pagination, Panel, SearchInput, Select, StatusBadge, Time } from "../components/ui";
import { useApi, usePaged } from "../lib/hooks";
import type { AuditEntry, Page } from "../lib/types";

export function AuditPage() {
  const { filters, setFilter, page, setPage, pageSize } = usePaged({ action: "", actor: "", outcome: "" }, 50);
  const entries = useApi<Page<AuditEntry>>("/audit", { ...filters, page, page_size: pageSize });
  const [selected, setSelected] = useState<AuditEntry | null>(null);

  return (
    <div>
      <PageHeader title="Audit log" subtitle="Append-only record of authentication, configuration and response actions. Secrets are scrubbed before storage." />
      <Panel bodyClassName="">
        <div className="flex flex-wrap gap-2 border-b border-slate-800 p-2">
          <SearchInput value={filters.action} onChange={(v) => setFilter("action", v)} placeholder="Action (e.g. auth.login)…" />
          <SearchInput value={filters.actor} onChange={(v) => setFilter("actor", v)} placeholder="Actor…" className="w-40" />
          <Select label="Outcome" value={filters.outcome} onChange={(v) => setFilter("outcome", v)} options={[["", "Any outcome"], "success", "failure", "locked"]} />
        </div>
        <ErrorBanner error={entries.error} />
        <DataTable
          rows={entries.data?.items}
          loading={entries.loading}
          rowKey={(e) => e.id}
          onRowClick={setSelected}
          empty="No audit entries match."
          columns={[
            { header: "Time", cell: (e) => <Time iso={e.at} relative={false} /> },
            { header: "Actor", cell: (e) => e.actor },
            { header: "Action", cell: (e) => <span className="mono">{e.action}</span> },
            { header: "Target", cell: (e) => (e.target_type ? <span className="mono text-slate-400">{e.target_type}:{e.target_id}</span> : "—") },
            { header: "Outcome", cell: (e) => <StatusBadge status={e.outcome} /> },
            { header: "Source IP", cell: (e) => <span className="mono">{e.ip_address || "—"}</span> },
          ]}
        />
        {entries.data && <Pagination page={page} pageSize={pageSize} total={entries.data.total} onPage={setPage} />}
      </Panel>
      {selected && (
        <Modal title={`Audit entry #${selected.id}`} onClose={() => setSelected(null)} wide>
          <JsonView value={selected} />
        </Modal>
      )}
    </div>
  );
}
