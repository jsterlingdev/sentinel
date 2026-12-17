import { useState } from "react";
import { useNavigate, useSearchParams } from "react-router";
import {
  DataTable,
  DemoTag,
  ErrorBanner,
  Field,
  Modal,
  PageHeader,
  Pagination,
  Panel,
  SearchInput,
  Select,
  SeverityBadge,
  StatusBadge,
  Time,
} from "../components/ui";
import { api } from "../lib/api";
import { useAuth } from "../lib/auth";
import { useAction, useApi, useDemoFilter } from "../lib/hooks";
import { useLiveRefresh } from "../lib/live";
import type { Incident, IncidentSummary, Page, Severity, User } from "../lib/types";

const PAGE_SIZE = 25;

export function IncidentsPage() {
  const demo = useDemoFilter();
  const { can } = useAuth();
  const navigate = useNavigate();
  const [params, setParams] = useSearchParams();
  const status = params.get("status") ?? "open";
  const severity = params.get("severity") ?? "";
  const assignee = params.get("assignee_id") ?? "";
  const q = params.get("q") ?? "";
  const page = Number(params.get("page") ?? "1") || 1;
  const [createOpen, setCreateOpen] = useState(false);
  const users = useApi<User[]>("/users");
  const incidents = useApi<Page<IncidentSummary>>("/incidents", {
    demo,
    status,
    severity,
    assignee_id: assignee,
    q,
    page,
    page_size: PAGE_SIZE,
  });
  useLiveRefresh(["incident."], incidents.reload);

  const set = (key: string, value: string) => {
    const next = new URLSearchParams(params);
    if (value) next.set(key, value);
    else next.delete(key);
    if (key !== "page") next.delete("page");
    setParams(next, { replace: true });
  };

  return (
    <div>
      <PageHeader
        title="Incidents"
        subtitle="Correlated alerts under investigation, with a full timeline from detection to closure."
        actions={can("incident:write") && <button className="btn btn-primary" onClick={() => setCreateOpen(true)}>New incident</button>}
      />
      <Panel bodyClassName="">
        <div className="flex flex-wrap gap-2 border-b border-slate-800 p-2">
          <Select
            label="Status"
            value={status}
            onChange={(v) => set("status", v)}
            options={[["open", "Open (not resolved)"], "new", "triaged", "investigating", "contained", "resolved", "closed", ["", "Any status"]]}
          />
          <Select label="Severity" value={severity} onChange={(v) => set("severity", v)} options={[["", "Any severity"], "critical", "high", "medium", "low", "info"]} />
          <Select
            label="Assignee"
            value={assignee}
            onChange={(v) => set("assignee_id", v)}
            options={[["", "Anyone"], ...(users.data ?? []).map((u): [string, string] => [String(u.id), u.username])]}
          />
          <SearchInput value={q} onChange={(v) => set("q", v)} placeholder="Search title / description…" />
        </div>
        <ErrorBanner error={incidents.error} />
        <DataTable
          rows={incidents.data?.items}
          loading={incidents.loading}
          rowKey={(i) => i.id}
          onRowClick={(i) => navigate(`/incidents/${i.id}`)}
          empty="No incidents match these filters."
          columns={[
            { header: "ID", cell: (i) => <span className="mono">INC-{i.id}</span> },
            { header: "Severity", cell: (i) => <SeverityBadge severity={i.severity} /> },
            {
              header: "Title",
              cell: (i) => (
                <>
                  {i.title}
                  {i.escalated && <span className="ml-1.5 text-[11px] font-semibold text-red-300">ESCALATED</span>}
                  <DemoTag show={i.is_demo} />
                </>
              ),
            },
            { header: "Status", cell: (i) => <StatusBadge status={i.status} /> },
            { header: "Assignee", cell: (i) => i.assignee_name ?? <span className="text-slate-500">unassigned</span> },
            { header: "Alerts", cell: (i) => i.alert_count, className: "text-right tabular-nums" },
            { header: "Opened", cell: (i) => <Time iso={i.created_at} /> },
            { header: "Updated", cell: (i) => <Time iso={i.updated_at} /> },
          ]}
        />
        {incidents.data && <Pagination page={page} pageSize={PAGE_SIZE} total={incidents.data.total} onPage={(p) => set("page", String(p))} />}
      </Panel>
      {createOpen && <NewIncidentDialog onClose={() => setCreateOpen(false)} />}
    </div>
  );
}

function NewIncidentDialog({ onClose }: { onClose: () => void }) {
  const navigate = useNavigate();
  const [title, setTitle] = useState("");
  const [severity, setSeverity] = useState<Severity>("medium");
  const [description, setDescription] = useState("");
  const action = useAction();
  const submit = async () => {
    const inc = await action.run(() => api<Incident>("/incidents", { method: "POST", body: { title, severity, description } }));
    if (inc) navigate(`/incidents/${inc.id}`);
  };
  return (
    <Modal
      title="New incident"
      onClose={onClose}
      footer={
        <>
          <button className="btn" onClick={onClose}>Cancel</button>
          <button className="btn btn-primary" disabled={action.busy || title.trim().length < 3} onClick={submit}>Create</button>
        </>
      }
    >
      <ErrorBanner error={action.error} />
      <Field label="Title">
        <input className="input w-full" value={title} onChange={(e) => setTitle(e.target.value)} maxLength={200} autoFocus />
      </Field>
      <Field label="Severity">
        <Select value={severity} onChange={(v) => setSeverity(v as Severity)} options={["critical", "high", "medium", "low", "info"]} className="w-full" />
      </Field>
      <Field label="Description">
        <textarea className="input h-28 w-full py-1" value={description} onChange={(e) => setDescription(e.target.value)} />
      </Field>
    </Modal>
  );
}
