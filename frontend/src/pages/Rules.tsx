import { Fragment, useState } from "react";
import { DataTable, ErrorBanner, Field, KeyValue, MitreTags, PageHeader, Panel, Select, SeverityBadge, Time } from "../components/ui";
import { api } from "../lib/api";
import { useAuth } from "../lib/auth";
import { useAction, useApi } from "../lib/hooks";
import type { Rule, Severity, Suppression } from "../lib/types";

export function RulesPage() {
  const { can } = useAuth();
  const rules = useApi<Rule[]>("/rules");
  const suppressions = useApi<Suppression[]>("/suppressions");
  const [expanded, setExpanded] = useState<string | null>(null);
  const action = useAction();
  const manage = can("rule:manage");

  const patch = async (rule: Rule, body: Record<string, unknown>) => {
    await action.run(() => api(`/rules/${rule.id}`, { method: "PATCH", body }));
    rules.reload();
  };
  const removeSuppression = async (s: Suppression) => {
    if (!window.confirm(`Remove suppression of ${s.match_key}=${s.match_value}? Matching detections will alert again.`)) return;
    await action.run(() => api(`/suppressions/${s.id}`, { method: "DELETE" }));
    suppressions.reload();
    rules.reload();
  };

  return (
    <div className="space-y-3">
      <PageHeader title="Detection rules" subtitle="Each rule documents what it detects, why, its ATT&CK mapping and its known false positives." />
      <ErrorBanner error={action.error ?? rules.error} />
      <Panel bodyClassName="">
        <table className="w-full text-left">
          <thead>
            <tr className="border-b border-slate-800 text-[11px] tracking-wide text-slate-400 uppercase">
              <th className="px-2 py-1.5">Rule</th>
              <th className="px-2 py-1.5">Category</th>
              <th className="px-2 py-1.5">Severity</th>
              <th className="px-2 py-1.5">ATT&amp;CK</th>
              <th className="px-2 py-1.5 text-right">Alerts 7d</th>
              <th className="px-2 py-1.5 text-right">Suppressions</th>
              <th className="px-2 py-1.5">Enabled</th>
            </tr>
          </thead>
          <tbody>
            {rules.data?.map((r) => (
              <Fragment key={r.id}>
                <tr className="cursor-pointer border-b border-slate-800/70 hover:bg-slate-800/40" onClick={() => setExpanded(expanded === r.id ? null : r.id)}>
                  <td className="px-2 py-1.5">
                    <div className="font-medium text-slate-100">{r.name}</div>
                    <div className="mono text-slate-500">{r.id}</div>
                  </td>
                  <td className="px-2 py-1.5">{r.category}</td>
                  <td className="px-2 py-1.5" onClick={(e) => e.stopPropagation()}>
                    {manage ? (
                      <Select
                        label="Severity"
                        value={r.severity_override ?? ""}
                        onChange={(v) => patch(r, v ? { severity_override: v as Severity } : { clear_severity_override: true })}
                        options={[["", `default (${r.default_severity})`], "critical", "high", "medium", "low", "info"]}
                        className="h-6"
                      />
                    ) : (
                      <SeverityBadge severity={r.severity_override ?? r.default_severity} />
                    )}
                  </td>
                  <td className="px-2 py-1.5"><MitreTags techniques={r.mitre} /></td>
                  <td className="px-2 py-1.5 text-right tabular-nums">{r.alerts_7d}</td>
                  <td className="px-2 py-1.5 text-right tabular-nums">{r.suppressions}</td>
                  <td className="px-2 py-1.5" onClick={(e) => e.stopPropagation()}>
                    <input type="checkbox" aria-label={`Enable ${r.name}`} checked={r.enabled} disabled={!manage || action.busy} onChange={(e) => patch(r, { enabled: e.target.checked })} />
                  </td>
                </tr>
                {expanded === r.id && (
                  <tr className="border-b border-slate-800 bg-slate-950/50">
                    <td colSpan={7} className="px-4 py-3">
                      <RuleDetail rule={r} manage={manage} onSave={(params) => patch(r, { parameters: params })} />
                    </td>
                  </tr>
                )}
              </Fragment>
            ))}
          </tbody>
        </table>
      </Panel>

      <Panel title="Suppressions" bodyClassName="">
        <DataTable
          rows={suppressions.data}
          loading={suppressions.loading}
          rowKey={(s) => s.id}
          empty="No suppressions. Create one from an alert when a detection is a confirmed false positive."
          columns={[
            { header: "Rule", cell: (s) => <span className="mono">{s.rule_id}</span> },
            { header: "Match", cell: (s) => <span className="mono">{s.match_key} = {s.match_value}</span> },
            { header: "Scope", cell: (s) => (s.endpoint_id ? `endpoint ${s.endpoint_id.slice(0, 8)}` : "global") },
            { header: "Reason", cell: (s) => s.reason },
            { header: "Hits", cell: (s) => s.hit_count, className: "text-right tabular-nums" },
            { header: "Expires", cell: (s) => (s.expires_at ? <Time iso={s.expires_at} relative={false} /> : <span className="text-amber-200">never</span>) },
            { header: "", cell: (s) => (can("suppression:manage") ? <button className="btn btn-sm" onClick={() => removeSuppression(s)}>Remove</button> : null) },
          ]}
        />
      </Panel>
    </div>
  );
}

function RuleDetail({ rule, manage, onSave }: { rule: Rule; manage: boolean; onSave: (params: Record<string, unknown>) => void }) {
  const [text, setText] = useState(JSON.stringify(rule.parameters, null, 2));
  const [error, setError] = useState<string | null>(null);
  const save = () => {
    try {
      const parsed: unknown = JSON.parse(text);
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) throw new Error("parameters must be a JSON object");
      setError(null);
      onSave(parsed as Record<string, unknown>);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  };
  return (
    <div className="grid gap-4 xl:grid-cols-2">
      <div className="space-y-2">
        <p>{rule.description}</p>
        <KeyValue
          rows={[
            ["Evaluated", rule.evaluated_on === "schedule" ? "by the scheduled health check" : "on every telemetry upload"],
            ["Known false positives", rule.false_positives || "—"],
            ["Last changed", rule.updated_at ? <Time iso={rule.updated_at} /> : "never (defaults)"],
          ]}
        />
      </div>
      <div>
        <Field label="Parameters" hint="Only known keys with the same type as the default are accepted by the server.">
          <textarea className="input mono h-40 w-full py-1" value={text} onChange={(e) => setText(e.target.value)} readOnly={!manage} spellCheck={false} />
        </Field>
        {error && <p className="mt-1 text-red-300">{error}</p>}
        {manage && (
          <div className="mt-2 flex gap-2">
            <button className="btn btn-primary btn-sm" onClick={save}>Save parameters</button>
            <button className="btn btn-sm" onClick={() => setText(JSON.stringify(rule.default_params, null, 2))}>Reset to defaults</button>
          </div>
        )}
      </div>
    </div>
  );
}
