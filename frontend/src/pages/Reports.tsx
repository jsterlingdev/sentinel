import { useState } from "react";
import { Link } from "react-router";
import { Markdown } from "../components/Markdown";
import { DataTable, DemoTag, ErrorBanner, Loading, PageHeader, Pagination, Panel, Select, Time } from "../components/ui";
import { downloadFile } from "../lib/api";
import { formatDateTime, humanize } from "../lib/format";
import { useAction, useApi, usePaged } from "../lib/hooks";
import type { Page, Report, ReportSummary } from "../lib/types";

export function ReportsPage() {
  const { filters, setFilter, page, setPage, pageSize } = usePaged({ kind: "" }, 25);
  const reports = useApi<Page<ReportSummary>>("/reports", { ...filters, page, page_size: pageSize });
  const [selected, setSelected] = useState<number | null>(null);

  return (
    <div>
      <PageHeader title="Reports" subtitle="Daily summaries and incident reports produced by automation workflows. Run them from Automation." />
      <div className="grid gap-3 xl:grid-cols-5">
        <Panel bodyClassName="" className="xl:col-span-2">
          <div className="flex gap-2 border-b border-slate-800 p-2">
            <Select label="Kind" value={filters.kind} onChange={(v) => setFilter("kind", v)} options={[["", "All reports"], ["daily_summary", "Daily summary"], ["incident", "Incident report"]]} />
          </div>
          <ErrorBanner error={reports.error} />
          <DataTable
            rows={reports.data?.items}
            loading={reports.loading}
            rowKey={(r) => r.id}
            onRowClick={(r) => setSelected(r.id)}
            rowClassName={(r) => (r.id === selected ? "bg-slate-800/60" : undefined)}
            empty="No reports yet. Run the Daily summary or Incident report workflow."
            columns={[
              { header: "Report", cell: (r) => <>{r.title}<DemoTag show={r.includes_demo_data} /></> },
              { header: "Kind", cell: (r) => humanize(r.kind) },
              { header: "Created", cell: (r) => <Time iso={r.created_at} /> },
            ]}
          />
          {reports.data && <Pagination page={page} pageSize={pageSize} total={reports.data.total} onPage={setPage} />}
        </Panel>
        <div className="xl:col-span-3">{selected ? <ReportView id={selected} /> : <Panel><p className="text-slate-500">Select a report to read it.</p></Panel>}</div>
      </div>
    </div>
  );
}

function ReportView({ id }: { id: number }) {
  const report = useApi<Report>(`/reports/${id}`);
  const action = useAction();
  if (!report.data) return report.error ? <ErrorBanner error={report.error} /> : <Loading />;
  const r = report.data;
  return (
    <Panel
      title={r.title}
      actions={
        <button className="btn btn-sm" disabled={action.busy} onClick={() => void action.run(() => downloadFile(`/reports/${r.id}/download`, `report-${r.id}.md`))}>
          Download .md
        </button>
      }
    >
      <ErrorBanner error={action.error} />
      <div className="mb-3 text-[12px] text-slate-500">
        Generated {formatDateTime(r.created_at)} by {r.created_by}
        {r.incident_id && (
          <>
            {" "}· <Link className="text-sky-400" to={`/incidents/${r.incident_id}`}>INC-{r.incident_id}</Link>
          </>
        )}
      </div>
      <Markdown source={r.content_markdown} />
    </Panel>
  );
}
