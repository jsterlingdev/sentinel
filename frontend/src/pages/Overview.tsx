import { Link, useNavigate } from "react-router";
import { HourlyBars } from "../components/charts";
import {
  DataTable,
  DemoTag,
  ErrorBanner,
  Loading,
  MitreTags,
  Notice,
  PageHeader,
  Panel,
  SeverityBadge,
  Stat,
  Time,
} from "../components/ui";
import { api } from "../lib/api";
import { useAuth } from "../lib/auth";
import { useAction, useApi, useDemoFilter } from "../lib/hooks";
import { useLiveRefresh } from "../lib/live";
import { SEVERITIES, type Alert, type Overview, type Page } from "../lib/types";

export function OverviewPage() {
  const demo = useDemoFilter();
  const { can } = useAuth();
  const navigate = useNavigate();
  const overview = useApi<Overview>("/overview", { demo });
  const recent = useApi<Page<Alert>>("/alerts", { demo, status: "open", page_size: 10 });
  const seed = useAction();
  useLiveRefresh(["alert.", "incident.", "endpoint.enrolled", "automation."], () => {
    overview.reload();
    recent.reload();
  });

  const o = overview.data;
  if (!o) return overview.error ? <ErrorBanner error={overview.error} /> : <Loading />;

  const totalActive = SEVERITIES.reduce((sum, s) => sum + o.active_alerts[s], 0);
  const isEmpty = o.endpoints.total === 0 && totalActive === 0;

  const loadDemo = async () => {
    await seed.run(() => api("/demo/seed", { method: "POST" }));
    overview.reload();
    recent.reload();
  };

  return (
    <div className="space-y-3">
      <PageHeader
        title="Security overview"
        subtitle={<>Generated <Time iso={o.generated_at} /> · figures are computed from stored telemetry{demo !== "all" && ` (${demo} data only)`}</>}
      />
      <ErrorBanner error={seed.error} />
      {isEmpty && (
        <Notice>
          No telemetry yet. Enroll an agent from <Link className="underline" to="/settings">Settings → Agent enrollment</Link>
          {can("demo:manage") && demo !== "real" && (
            <>
              {" "}or{" "}
              <button className="underline" onClick={loadDemo} disabled={seed.busy}>
                load the demo lab
              </button>{" "}
              (clearly labelled synthetic data)
            </>
          )}
          .
        </Notice>
      )}

      <div className="grid grid-cols-2 gap-2 md:grid-cols-4 xl:grid-cols-8">
        <Stat label="Endpoints" value={o.endpoints.total} hint={`${o.endpoints.online ?? 0} online · ${o.endpoints.offline ?? 0} offline`} tone={o.endpoints.offline ? "warn" : undefined} />
        <Stat label="Critical alerts" value={o.active_alerts.critical} tone={o.active_alerts.critical ? "bad" : "good"} hint="open + acknowledged" />
        <Stat label="High alerts" value={o.active_alerts.high} tone={o.active_alerts.high ? "warn" : undefined} />
        <Stat label="All active alerts" value={totalActive} />
        <Stat label="Open incidents" value={o.open_incidents} tone={o.open_incidents ? "warn" : undefined} />
        <Stat label="MTTR (30d)" value={o.mttr_hours_30d === null ? "—" : `${o.mttr_hours_30d}h`} hint="created → resolved" />
        <Stat label="Events (24h)" value={o.events_24h.toLocaleString()} hint={`${o.fim_changes_24h} file changes`} />
        <Stat label="Approvals" value={o.pending_approvals} hint="automation runs waiting" tone={o.pending_approvals ? "warn" : undefined} />
      </div>

      <div className="grid gap-3 xl:grid-cols-3">
        <Panel title="Alerts raised · last 24h" className="xl:col-span-2">
          <HourlyBars values={o.alerts_last_24h_hourly} endTime={new Date(o.generated_at)} />
        </Panel>
        <Panel title="Active alerts by severity">
          <div className="space-y-1.5">
            {SEVERITIES.map((s) => (
              <Link key={s} to={`/alerts?severity=${s}`} className="flex items-center justify-between hover:text-sky-300">
                <SeverityBadge severity={s} />
                <span className="tabular-nums">{o.active_alerts[s]}</span>
              </Link>
            ))}
          </div>
        </Panel>
      </div>

      <div className="grid gap-3 xl:grid-cols-3">
        <Panel title="Open alerts" className="xl:col-span-2" bodyClassName="" actions={<Link to="/alerts" className="text-[12px] text-sky-400">View all</Link>}>
          <DataTable
            rows={recent.data?.items}
            loading={recent.loading}
            rowKey={(a) => a.id}
            onRowClick={(a) => navigate(`/alerts/${a.id}`)}
            empty="No open alerts."
            columns={[
              { header: "Severity", cell: (a) => <SeverityBadge severity={a.severity} /> },
              { header: "Alert", cell: (a) => <>{a.title}<DemoTag show={a.is_demo} /></> },
              { header: "Host", cell: (a) => a.hostname ?? "—", className: "whitespace-nowrap" },
              { header: "Last seen", cell: (a) => <Time iso={a.last_seen_at} /> },
            ]}
          />
        </Panel>
        <div className="space-y-3">
          <Panel title="ATT&CK techniques · 7d" bodyClassName="">
            <DataTable
              rows={o.mitre_7d}
              rowKey={(t) => t.id}
              empty="No mapped detections in the last 7 days."
              columns={[
                { header: "Technique", cell: (t) => <MitreTags techniques={[t]} /> },
                { header: "Name", cell: (t) => <span title={t.tactic}>{t.name}</span> },
                { header: "Alerts", cell: (t) => t.count, className: "text-right tabular-nums" },
              ]}
            />
          </Panel>
          <Panel title="Top rules · 7d" bodyClassName="">
            <DataTable
              rows={o.alerts_by_rule_7d}
              rowKey={(r) => r.rule_id}
              empty="No alerts in the last 7 days."
              columns={[
                { header: "Rule", cell: (r) => <Link className="mono hover:text-sky-300" to={`/alerts?rule_id=${r.rule_id}&status=`}>{r.rule_id}</Link> },
                { header: "Alerts", cell: (r) => r.count, className: "text-right tabular-nums" },
              ]}
            />
          </Panel>
        </div>
      </div>
    </div>
  );
}
