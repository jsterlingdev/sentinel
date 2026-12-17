import { useState } from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router";
import {
  DataTable,
  DemoTag,
  ErrorBanner,
  EvidenceTable,
  Field,
  KeyValue,
  Loading,
  MitreTags,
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
import type { Alert, AlertStatus, Incident, Page, Rule } from "../lib/types";

const PAGE_SIZE = 50;

export function AlertsPage() {
  const demo = useDemoFilter();
  const navigate = useNavigate();
  const [params, setParams] = useSearchParams();
  const status = params.get("status") ?? "active";
  const severity = params.get("severity") ?? "";
  const ruleId = params.get("rule_id") ?? "";
  const q = params.get("q") ?? "";
  const page = Number(params.get("page") ?? "1") || 1;
  const rules = useApi<Rule[]>("/rules");
  const alerts = useApi<Page<Alert>>("/alerts", {
    demo,
    status,
    severity,
    rule_id: ruleId,
    q,
    page,
    page_size: PAGE_SIZE,
  });
  useLiveRefresh(["alert."], alerts.reload);

  const set = (key: string, value: string) => {
    const next = new URLSearchParams(params);
    if (value) next.set(key, value);
    else next.delete(key);
    if (key !== "page") next.delete("page");
    setParams(next, { replace: true });
  };

  return (
    <div>
      <PageHeader title="Alerts" subtitle="Detections raised by the rule engine. Repeat occurrences are deduplicated into one alert." />
      <Panel bodyClassName="">
        <div className="flex flex-wrap gap-2 border-b border-slate-800 p-2">
          <Select
            label="Status"
            value={status}
            onChange={(v) => set("status", v)}
            options={[["active", "Active (open + ack)"], ["open", "Open"], ["acknowledged", "Acknowledged"], ["resolved", "Resolved"], ["false_positive", "False positive"], ["", "Any status"]]}
          />
          <Select label="Severity" value={severity} onChange={(v) => set("severity", v)} options={[["", "Any severity"], "critical", "high", "medium", "low", "info"]} />
          <Select
            label="Rule"
            value={ruleId}
            onChange={(v) => set("rule_id", v)}
            options={[["", "Any rule"], ...(rules.data ?? []).map((r): [string, string] => [r.id, r.name])]}
            className="max-w-64"
          />
          <SearchInput value={q} onChange={(v) => set("q", v)} placeholder="Search title or explanation…" />
        </div>
        <ErrorBanner error={alerts.error} />
        <DataTable
          rows={alerts.data?.items}
          loading={alerts.loading}
          rowKey={(a) => a.id}
          onRowClick={(a) => navigate(`/alerts/${a.id}`)}
          empty="No alerts match these filters."
          columns={[
            { header: "Severity", cell: (a) => <SeverityBadge severity={a.severity} /> },
            { header: "Alert", cell: (a) => <>{a.title}<DemoTag show={a.is_demo} /></> },
            { header: "Host", cell: (a) => a.hostname ?? "—", className: "whitespace-nowrap" },
            { header: "Rule", cell: (a) => <span className="mono text-slate-400">{a.rule_id}</span> },
            { header: "ATT&CK", cell: (a) => <MitreTags techniques={a.mitre} max={2} /> },
            { header: "Count", cell: (a) => a.occurrence_count, className: "text-right tabular-nums" },
            { header: "Last seen", cell: (a) => <Time iso={a.last_seen_at} /> },
            { header: "Status", cell: (a) => <StatusBadge status={a.status} /> },
            {
              header: "Incident",
              cell: (a) =>
                a.incident_id ? (
                  <Link className="text-sky-400" to={`/incidents/${a.incident_id}`} onClick={(e) => e.stopPropagation()}>
                    INC-{a.incident_id}
                  </Link>
                ) : (
                  "—"
                ),
            },
          ]}
        />
        {alerts.data && <Pagination page={page} pageSize={PAGE_SIZE} total={alerts.data.total} onPage={(p) => set("page", String(p))} />}
      </Panel>
    </div>
  );
}

const SUPPRESS_KEYS = ["process_name", "exe", "username", "source_ip", "path", "port", "service", "remote_address", "indicator", "hostname", "metric"];

export function AlertDetailPage() {
  const { id } = useParams();
  const { can } = useAuth();
  const navigate = useNavigate();
  const alert = useApi<Alert>(`/alerts/${id}`);
  const action = useAction();
  const [suppressOpen, setSuppressOpen] = useState(false);
  const [incidentOpen, setIncidentOpen] = useState(false);
  useLiveRefresh(["alert."], alert.reload);

  if (!alert.data) return alert.error ? <ErrorBanner error={alert.error} /> : <Loading />;
  const a = alert.data;

  const setStatus = async (status: AlertStatus) => {
    await action.run(() => api(`/alerts/${a.id}`, { method: "PATCH", body: { status } }));
    alert.reload();
  };

  return (
    <div className="space-y-3">
      <PageHeader
        title={`Alert #${a.id}`}
        subtitle={<Link to="/alerts" className="text-sky-400">← All alerts</Link>}
        actions={
          <>
            {can("alert:triage") && a.status !== "acknowledged" && a.status === "open" && (
              <button className="btn" disabled={action.busy} onClick={() => setStatus("acknowledged")}>Acknowledge</button>
            )}
            {can("alert:triage") && (a.status === "open" || a.status === "acknowledged") && (
              <>
                <button className="btn" disabled={action.busy} onClick={() => setStatus("resolved")}>Resolve</button>
                <button className="btn" disabled={action.busy} onClick={() => setStatus("false_positive")}>False positive</button>
              </>
            )}
            {can("alert:triage") && (a.status === "resolved" || a.status === "false_positive") && (
              <button className="btn" disabled={action.busy} onClick={() => setStatus("open")}>Reopen</button>
            )}
            {can("suppression:manage") && <button className="btn" onClick={() => setSuppressOpen(true)}>Suppress…</button>}
            {can("incident:write") && !a.incident_id && (
              <button className="btn btn-primary" onClick={() => setIncidentOpen(true)}>Create incident</button>
            )}
            {can("assistant:use") && (
              <button className="btn" onClick={() => navigate(`/assistant?task=investigate_alert&alert_ids=${a.id}`)}>Ask assistant</button>
            )}
          </>
        }
      />
      <ErrorBanner error={action.error} />
      <div className="grid gap-3 xl:grid-cols-3">
        <Panel title="Detection" className="xl:col-span-2">
          <div className="mb-2 flex items-center gap-2">
            <SeverityBadge severity={a.severity} />
            <span className="text-[14px] font-semibold text-slate-100">{a.title}</span>
            <DemoTag show={a.is_demo} />
          </div>
          <div className="mb-1 text-[11px] font-semibold tracking-wide text-slate-400 uppercase">Why this fired</div>
          <p className="whitespace-pre-wrap">{a.explanation}</p>
        </Panel>
        <Panel title="Context">
          <KeyValue
            rows={[
              ["Status", <StatusBadge key="s" status={a.status} />],
              ["Endpoint", a.endpoint_id ? <Link className="text-sky-400" to={`/endpoints/${a.endpoint_id}`}>{a.hostname ?? a.endpoint_id}</Link> : "—"],
              ["Rule", <span key="r" className="mono">{a.rule_id}</span>],
              ["Occurrences", a.occurrence_count],
              ["First seen", <Time key="f" iso={a.first_seen_at} relative={false} />],
              ["Last seen", <Time key="l" iso={a.last_seen_at} relative={false} />],
              ["Incident", a.incident_id ? <Link className="text-sky-400" to={`/incidents/${a.incident_id}`}>INC-{a.incident_id}</Link> : "—"],
            ]}
          />
        </Panel>
      </div>
      <Panel title="MITRE ATT&CK mapping">
        {a.mitre.length ? (
          <DataTable
            rows={a.mitre}
            rowKey={(t) => t.id}
            columns={[
              { header: "ID", cell: (t) => <MitreTags techniques={[t]} /> },
              { header: "Technique", cell: (t) => t.name },
              { header: "Tactic", cell: (t) => t.tactic },
            ]}
          />
        ) : (
          <p className="text-slate-400">This rule is intentionally not mapped: the behaviour is not specific enough to one technique.</p>
        )}
      </Panel>
      <Panel title={`Evidence (${a.evidence.length})`} bodyClassName="">
        <p className="border-b border-slate-800 px-3 py-1.5 text-[12px] text-slate-500">
          Raw values reported by the agent. Treat as untrusted input: command lines and log text may contain attacker-controlled content.
        </p>
        <EvidenceTable items={a.evidence} />
      </Panel>
      {suppressOpen && <SuppressDialog alert={a} onClose={() => setSuppressOpen(false)} onDone={alert.reload} />}
      {incidentOpen && <CreateIncidentDialog alert={a} onClose={() => setIncidentOpen(false)} />}
    </div>
  );
}

function SuppressDialog({ alert, onClose, onDone }: { alert: Alert; onClose: () => void; onDone: () => void }) {
  const available = SUPPRESS_KEYS.filter((k) => alert.evidence.some((e) => e[k] !== undefined && e[k] !== ""));
  const [matchKey, setMatchKey] = useState(available[0] ?? "process_name");
  const [reason, setReason] = useState("");
  const [scope, setScope] = useState("endpoint");
  const [days, setDays] = useState("30");
  const action = useAction();
  const submit = async () => {
    const ok = await action.run(async () => {
      await api(`/alerts/${alert.id}/suppress`, {
        method: "POST",
        body: { match_key: matchKey, reason, scope, expires_in_days: days ? Number(days) : null },
      });
      return true;
    });
    if (ok) {
      onDone();
      onClose();
    }
  };
  return (
    <Modal
      title="Suppress future matches"
      onClose={onClose}
      footer={
        <>
          <button className="btn" onClick={onClose}>Cancel</button>
          <button className="btn btn-primary" disabled={action.busy || reason.trim().length < 5} onClick={submit}>Create suppression</button>
        </>
      }
    >
      <p className="text-slate-400">
        Future detections from <span className="mono">{alert.rule_id}</span> whose evidence has the same value for the chosen attribute will be
        dropped (and counted). Prefer narrow, expiring suppressions.
      </p>
      <ErrorBanner error={action.error} />
      <Field label="Attribute">
        <Select value={matchKey} onChange={setMatchKey} options={available.length ? available : SUPPRESS_KEYS} className="w-full" />
      </Field>
      <Field label="Scope">
        <Select value={scope} onChange={setScope} options={[["endpoint", "This endpoint only"], ["global", "All endpoints"]]} className="w-full" />
      </Field>
      <Field label="Expires after (days)" hint="Leave empty for no expiry (not recommended).">
        <input className="input w-full" type="number" min={1} max={365} value={days} onChange={(e) => setDays(e.target.value)} />
      </Field>
      <Field label="Reason" hint="Recorded in the audit log.">
        <textarea className="input h-20 w-full py-1" value={reason} onChange={(e) => setReason(e.target.value)} maxLength={500} />
      </Field>
    </Modal>
  );
}

function CreateIncidentDialog({ alert, onClose }: { alert: Alert; onClose: () => void }) {
  const navigate = useNavigate();
  const [title, setTitle] = useState(alert.title);
  const [description, setDescription] = useState(alert.explanation);
  const action = useAction();
  const submit = async () => {
    const inc = await action.run(() =>
      api<Incident>("/incidents", { method: "POST", body: { title, severity: alert.severity, description, alert_ids: [alert.id] } }),
    );
    if (inc) navigate(`/incidents/${inc.id}`);
  };
  return (
    <Modal
      title="Create incident from alert"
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
        <input className="input w-full" value={title} onChange={(e) => setTitle(e.target.value)} maxLength={200} />
      </Field>
      <Field label="Description">
        <textarea className="input h-28 w-full py-1" value={description} onChange={(e) => setDescription(e.target.value)} />
      </Field>
    </Modal>
  );
}
