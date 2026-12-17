import { Fragment, useState } from "react";
import { ErrorBanner, Field, JsonView, Modal, Notice, PageHeader, Pagination, Panel, Select, StatusBadge, Time } from "../components/ui";
import { api } from "../lib/api";
import { useAuth } from "../lib/auth";
import { formatDuration } from "../lib/format";
import { useAction, useApi, usePaged } from "../lib/hooks";
import { useLiveRefresh } from "../lib/live";
import type { Page, Run, Workflow } from "../lib/types";

export function AutomationPage() {
  const { can, user } = useAuth();
  const workflows = useApi<Workflow[]>("/automation/workflows");
  const { filters, setFilter, page, setPage, pageSize } = usePaged({ status: "", workflow_key: "" }, 25);
  const runs = useApi<Page<Run>>("/automation/runs", { ...filters, page, page_size: pageSize });
  const pending = useApi<Page<Run>>("/automation/runs", { status: "pending_approval", page_size: 50 });
  const action = useAction();
  const [runTarget, setRunTarget] = useState<{ wf: Workflow; dryRun: boolean } | null>(null);
  const [expanded, setExpanded] = useState<number | null>(null);
  const reloadAll = () => {
    workflows.reload();
    runs.reload();
    pending.reload();
  };
  useLiveRefresh(["automation."], reloadAll);

  const toggle = async (wf: Workflow, enabled: boolean) => {
    await action.run(() => api(`/automation/workflows/${wf.key}`, { method: "PATCH", body: { enabled } }));
    workflows.reload();
  };
  const decide = async (run: Run, decision: "approve" | "reject") => {
    await action.run(() => api(`/automation/runs/${run.id}/${decision}`, { method: "POST" }));
    reloadAll();
  };

  return (
    <div className="space-y-3">
      <PageHeader
        title="Automation"
        subtitle="Scheduled and on-demand workflows. No workflow changes endpoint configuration; sensitive runs require a second administrator."
      />
      <ErrorBanner error={action.error} />

      {pending.data && pending.data.total > 0 && (
        <Panel title={`Awaiting approval (${pending.data.total})`} className="border-amber-900">
          <div className="space-y-2">
            {pending.data.items.map((r) => (
              <div key={r.id} className="flex flex-wrap items-center justify-between gap-2 rounded border border-slate-800 p-2">
                <div>
                  <span className="font-medium text-slate-100">{r.workflow_key}</span> requested by {r.requested_by_name || "system"} <Time iso={r.created_at} />
                  <div className="mono text-slate-400">{JSON.stringify(r.parameters)}</div>
                </div>
                {can("automation:approve") ? (
                  r.requested_by_name === user?.username ? (
                    <span className="text-[12px] text-slate-500">Another administrator must approve your request.</span>
                  ) : (
                    <div className="flex gap-2">
                      <button className="btn btn-primary btn-sm" disabled={action.busy} onClick={() => decide(r, "approve")}>Approve &amp; run</button>
                      <button className="btn btn-sm" disabled={action.busy} onClick={() => decide(r, "reject")}>Reject</button>
                    </div>
                  )
                ) : (
                  <span className="text-[12px] text-slate-500">Waiting for an administrator.</span>
                )}
              </div>
            ))}
          </div>
        </Panel>
      )}

      <Panel title="Workflows" bodyClassName="">
        <table className="w-full text-left">
          <thead>
            <tr className="border-b border-slate-800 text-[11px] tracking-wide text-slate-400 uppercase">
              <th className="px-2 py-1.5">Workflow</th>
              <th className="px-2 py-1.5">Schedule</th>
              <th className="px-2 py-1.5">Approval</th>
              <th className="px-2 py-1.5">Last run</th>
              <th className="px-2 py-1.5">Enabled</th>
              <th className="px-2 py-1.5" />
            </tr>
          </thead>
          <tbody>
            {workflows.data?.map((wf) => (
              <tr key={wf.key} className="border-b border-slate-800/70 align-top">
                <td className="px-2 py-1.5">
                  <div className="font-medium text-slate-100">{wf.name}</div>
                  <div className="max-w-xl text-slate-400">{wf.description}</div>
                </td>
                <td className="px-2 py-1.5 whitespace-nowrap">{wf.interval_seconds ? `every ${formatDuration(wf.interval_seconds)}` : "on demand"}</td>
                <td className="px-2 py-1.5">{wf.always_requires_approval ? <span className="text-amber-200">required</span> : "—"}</td>
                <td className="px-2 py-1.5">
                  {wf.last_run ? (
                    <span className="flex items-center gap-1.5">
                      <StatusBadge status={wf.last_run.status} /> <Time iso={wf.last_run.created_at} />
                    </span>
                  ) : (
                    <span className="text-slate-500">never</span>
                  )}
                </td>
                <td className="px-2 py-1.5">
                  <input type="checkbox" aria-label={`Enable ${wf.name}`} checked={wf.enabled} disabled={!can("automation:manage") || action.busy} onChange={(e) => toggle(wf, e.target.checked)} />
                </td>
                <td className="px-2 py-1.5 whitespace-nowrap">
                  {can("automation:run") && (
                    <div className="flex gap-1">
                      <button className="btn btn-sm" onClick={() => setRunTarget({ wf, dryRun: true })}>Dry run</button>
                      <button className="btn btn-sm" onClick={() => setRunTarget({ wf, dryRun: false })}>Run…</button>
                    </div>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </Panel>

      <Panel title="Execution history" bodyClassName="">
        <div className="flex gap-2 border-b border-slate-800 p-2">
          <Select label="Workflow" value={filters.workflow_key} onChange={(v) => setFilter("workflow_key", v)} options={[["", "All workflows"], ...(workflows.data ?? []).map((w): [string, string] => [w.key, w.name])]} />
          <Select label="Status" value={filters.status} onChange={(v) => setFilter("status", v)} options={[["", "Any status"], "succeeded", "failed", "pending_approval", "rejected", "queued", "running"]} />
        </div>
        <table className="w-full text-left">
          <thead>
            <tr className="border-b border-slate-800 text-[11px] tracking-wide text-slate-400 uppercase">
              <th className="px-2 py-1.5">#</th>
              <th className="px-2 py-1.5">Workflow</th>
              <th className="px-2 py-1.5">Trigger</th>
              <th className="px-2 py-1.5">Status</th>
              <th className="px-2 py-1.5 text-right">Attempts</th>
              <th className="px-2 py-1.5">Requested</th>
              <th className="px-2 py-1.5">Finished</th>
            </tr>
          </thead>
          <tbody>
            {runs.data?.items.map((r) => (
              <Fragment key={r.id}>
                <tr className="cursor-pointer border-b border-slate-800/70 hover:bg-slate-800/40" onClick={() => setExpanded(expanded === r.id ? null : r.id)}>
                  <td className="mono px-2 py-1.5">{r.id}</td>
                  <td className="px-2 py-1.5">
                    {r.workflow_key}
                    {r.dry_run && <span className="ml-1.5 rounded-sm border border-slate-600 px-1 text-[10px] text-slate-300">DRY RUN</span>}
                  </td>
                  <td className="px-2 py-1.5">{r.trigger}</td>
                  <td className="px-2 py-1.5"><StatusBadge status={r.status} /></td>
                  <td className="px-2 py-1.5 text-right tabular-nums">{r.attempts}</td>
                  <td className="px-2 py-1.5">{r.requested_by_name || "scheduler"} · <Time iso={r.created_at} /></td>
                  <td className="px-2 py-1.5"><Time iso={r.finished_at} /></td>
                </tr>
                {expanded === r.id && (
                  <tr className="border-b border-slate-800 bg-slate-950/50">
                    <td colSpan={7} className="space-y-2 px-4 py-3">
                      {r.error && <ErrorBanner error={r.error} />}
                      {r.approved_by_name && <div className="text-slate-400">Approved by {r.approved_by_name}</div>}
                      <div className="grid gap-3 xl:grid-cols-2">
                        <div><div className="label">Parameters</div><JsonView value={r.parameters} /></div>
                        <div><div className="label">Result</div><JsonView value={r.result} /></div>
                      </div>
                    </td>
                  </tr>
                )}
              </Fragment>
            ))}
          </tbody>
        </table>
        {runs.data && runs.data.items.length === 0 && <p className="py-6 text-center text-slate-500">No runs yet.</p>}
        {runs.data && <Pagination page={page} pageSize={pageSize} total={runs.data.total} onPage={setPage} />}
      </Panel>
      {runTarget && <RunDialog wf={runTarget.wf} dryRun={runTarget.dryRun} onClose={() => setRunTarget(null)} onDone={reloadAll} />}
    </div>
  );
}

function RunDialog({ wf, dryRun, onClose, onDone }: { wf: Workflow; dryRun: boolean; onClose: () => void; onDone: () => void }) {
  const [text, setText] = useState(JSON.stringify(wf.parameters, null, 2));
  const [result, setResult] = useState<Run | null>(null);
  const action = useAction();
  const submit = async () => {
    const run = await action.run(() => {
      const parameters: unknown = JSON.parse(text);
      return api<Run>(`/automation/workflows/${wf.key}/run`, { method: "POST", body: { parameters, dry_run: dryRun } });
    });
    if (run) {
      setResult(run);
      onDone();
    }
  };
  return (
    <Modal
      title={`${dryRun ? "Dry run" : "Run"}: ${wf.name}`}
      onClose={onClose}
      wide
      footer={
        result ? (
          <button className="btn" onClick={onClose}>Close</button>
        ) : (
          <>
            <button className="btn" onClick={onClose}>Cancel</button>
            <button className="btn btn-primary" disabled={action.busy} onClick={submit}>{dryRun ? "Simulate" : "Run now"}</button>
          </>
        )
      }
    >
      {dryRun ? (
        <Notice>A dry run executes inside a database savepoint that is rolled back, and sends no notifications. It shows what the workflow would do.</Notice>
      ) : (
        wf.always_requires_approval && <Notice tone="warn">This workflow requires approval by a different administrator before it executes.</Notice>
      )}
      <ErrorBanner error={action.error} />
      {result ? (
        <>
          <div className="flex items-center gap-2">Run #{result.id}: <StatusBadge status={result.status} /></div>
          {result.error && <ErrorBanner error={result.error} />}
          <JsonView value={result.result} />
        </>
      ) : (
        <Field label="Parameters (JSON)">
          <textarea className="input mono h-40 w-full py-1" value={text} onChange={(e) => setText(e.target.value)} spellCheck={false} />
        </Field>
      )}
    </Modal>
  );
}
