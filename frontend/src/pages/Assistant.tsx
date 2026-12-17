import { useState } from "react";
import { useSearchParams } from "react-router";
import { Markdown } from "../components/Markdown";
import { ErrorBanner, Field, KeyValue, Notice, PageHeader, Panel, Select } from "../components/ui";
import { api } from "../lib/api";
import { useAuth } from "../lib/auth";
import { useAction, useApi } from "../lib/hooks";
import type { AssistantAnswer, AssistantStatus, Rule } from "../lib/types";

type Task = "investigate_alert" | "summarize_alerts" | "draft_incident_report" | "explain_rule" | "explain_term";

const TASKS: [Task, string][] = [
  ["investigate_alert", "Investigate an alert"],
  ["summarize_alerts", "Summarize several alerts"],
  ["draft_incident_report", "Draft an incident report"],
  ["explain_rule", "Explain a detection rule"],
  ["explain_term", "Explain a security term"],
];

export function AssistantPage() {
  const { can } = useAuth();
  const [params] = useSearchParams();
  const status = useApi<AssistantStatus>("/assistant/status");
  const rules = useApi<Rule[]>("/rules");
  const [task, setTask] = useState<Task>((params.get("task") as Task | null) ?? "investigate_alert");
  const [alertIds, setAlertIds] = useState(params.get("alert_ids") ?? "");
  const [incidentId, setIncidentId] = useState(params.get("incident_id") ?? "");
  const [ruleId, setRuleId] = useState("");
  const [term, setTerm] = useState("");
  const [question, setQuestion] = useState("");
  const [answer, setAnswer] = useState<AssistantAnswer | null>(null);
  const action = useAction();

  const ask = async () => {
    const ids = alertIds
      .split(/[\s,]+/)
      .map((s) => Number(s.replace(/^#/, "")))
      .filter((n) => Number.isInteger(n) && n > 0);
    const body = {
      task,
      alert_ids: ids,
      incident_id: incidentId ? Number(incidentId) : null,
      rule_id: ruleId || null,
      term: term || null,
      question,
    };
    const result = await action.run(() => api<AssistantAnswer>("/assistant/ask", { method: "POST", body }));
    if (result) setAnswer(result);
  };

  const s = status.data;
  return (
    <div className="space-y-3">
      <PageHeader title="Analyst assistant" subtitle="Optional AI help for triage and reporting. The platform works fully without it." />
      {s && !s.ai_enabled && (
        <Notice>
          Running in <strong>offline mode</strong>: answers come from built-in playbooks and rule documentation, and no data leaves the server. Set{" "}
          <span className="mono">SENTINEL_AI_PROVIDER</span> and an API key to enable an external model.
        </Notice>
      )}
      {s?.ai_enabled && (
        <Notice tone="warn">
          External provider <strong>{s.provider}</strong> ({s.model}) is enabled. Before sending, usernames, hostnames, IPs and emails are replaced with placeholders and
          secrets are removed; event text is passed as untrusted data. Verify every suggestion against the evidence.
        </Notice>
      )}
      {!can("assistant:use") && <Notice tone="warn">Your role cannot use the assistant.</Notice>}
      <div className="grid gap-3 xl:grid-cols-3">
        <Panel title="Request">
          <div className="space-y-3">
            <Field label="Task"><Select value={task} onChange={(v) => setTask(v as Task)} options={TASKS} className="w-full" /></Field>
            {(task === "investigate_alert" || task === "summarize_alerts") && (
              <Field label="Alert IDs" hint="Comma-separated, e.g. 12, 15">
                <input className="input w-full" value={alertIds} onChange={(e) => setAlertIds(e.target.value)} />
              </Field>
            )}
            {task === "draft_incident_report" && (
              <Field label="Incident ID"><input className="input w-full" value={incidentId} onChange={(e) => setIncidentId(e.target.value)} inputMode="numeric" /></Field>
            )}
            {task === "explain_rule" && (
              <Field label="Rule">
                <Select value={ruleId} onChange={setRuleId} options={[["", "Choose a rule…"], ...(rules.data ?? []).map((r): [string, string] => [r.id, r.name])]} className="w-full" />
              </Field>
            )}
            {task === "explain_term" && (
              <Field label="Term"><input className="input w-full" value={term} onChange={(e) => setTerm(e.target.value)} placeholder="e.g. LOLBin, lateral movement, JWT" /></Field>
            )}
            <Field label="Additional question (optional)">
              <textarea className="input h-20 w-full py-1" value={question} onChange={(e) => setQuestion(e.target.value)} maxLength={2000} />
            </Field>
            <button className="btn btn-primary" disabled={action.busy || !can("assistant:use")} onClick={ask}>
              {action.busy ? "Working…" : "Ask"}
            </button>
          </div>
        </Panel>
        <Panel title="Answer" className="xl:col-span-2">
          <ErrorBanner error={action.error} />
          {!answer && <p className="text-slate-500">The answer separates evidence from assumptions and lists recommended next steps.</p>}
          {answer && (
            <div className="space-y-3">
              {answer.injection_warnings.length > 0 && (
                <Notice tone="warn">
                  Possible prompt-injection text was found in the event data.{" "}
                  {answer.data_sent ? "It was sent to the model only as quoted, untrusted data." : "Treat it as attacker-controlled content."}
                  <ul className="mt-1 list-disc pl-5">
                    {answer.injection_warnings.map((w) => (
                      <li key={w}>{w}</li>
                    ))}
                  </ul>
                </Notice>
              )}
              <Markdown source={answer.content} />
              <div className="border-t border-slate-800 pt-2 text-[12px] text-slate-400">
                <KeyValue
                  rows={[
                    ["Provider", `${answer.provider}${answer.model ? ` · ${answer.model}` : ""}`],
                    ["Data sent externally", answer.data_sent ? "yes (redacted)" : "no"],
                    ["Redactions", Object.entries(answer.redactions).map(([k, v]) => `${k}: ${v}`).join(", ") || "none"],
                  ]}
                />
                <p className="mt-2 italic">{answer.disclaimer}</p>
              </div>
            </div>
          )}
        </Panel>
      </div>
    </div>
  );
}
