"""Built-in automation workflows.

Guard-rails shared by every workflow:
* They act only on Sentinel's own data (alerts, incidents, reports) and outbound
  notifications. None of them touches endpoint configuration.
* ``ctx.dry_run`` workflows run inside a database savepoint that is rolled back, and every
  external side effect goes through ``ctx.notify`` which records instead of sending.
* Workflows that send data off the platform or revoke access declare
  ``requires_approval`` and wait for a second person (four-eyes principle).
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, ClassVar

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from sentinel.server.automation.notifications import (
    NotificationConfigError,
    configured_channels,
    send_email,
    send_webhook,
)
from sentinel.server.config import Settings
from sentinel.server.db import delete_count
from sentinel.server.detection.alerts import process_detections
from sentinel.server.detection.base import Detection
from sentinel.server.detection.engine import load_rule_configs
from sentinel.server.detection.rules.host import EndpointOfflineRule
from sentinel.server.models import (
    Alert,
    AlertStatus,
    AuditLog,
    ConnectionHistory,
    Endpoint,
    FileIntegrityEvent,
    Incident,
    MetricSample,
    Report,
    SecurityEventRecord,
    Severity,
)
from sentinel.server.services import incidents as incident_service
from sentinel.server.services import settings as runtime_settings

Sender = Callable[[str, str, dict[str, Any]], list[dict[str, Any]]]


class WorkflowInputError(ValueError):
    """Bad parameters; never retried."""


@dataclass
class WorkflowContext:
    session: Session
    settings: Settings
    params: dict[str, Any]
    dry_run: bool
    now: datetime
    actor: str
    sender: Sender | None = None
    log: list[str] = field(default_factory=list)
    notifications: list[dict[str, Any]] = field(default_factory=list)

    def info(self, message: str) -> None:
        self.log.append(message)

    def notify(self, subject: str, body: str, payload: dict[str, Any]) -> None:
        if self.dry_run:
            self.notifications.append(
                {"dry_run": True, "subject": subject, "channels": configured_channels(self.settings)}
            )
            self.info(f"[dry-run] would notify: {subject}")
            return
        sender = self.sender or default_sender(self.settings)
        sent = sender(subject, body, payload)
        self.notifications.extend(sent)
        self.info(f"notified via {', '.join(s.get('channel', '?') for s in sent) or 'no channel'}: {subject}")


def default_sender(settings: Settings) -> Sender:
    def send(subject: str, body: str, payload: dict[str, Any]) -> list[dict[str, Any]]:
        results: list[dict[str, Any]] = []
        channels = configured_channels(settings)
        if not channels:
            return [{"channel": "none", "detail": "no notification channel configured"}]
        if "webhook" in channels:
            results.append(send_webhook(settings, {"subject": subject, **payload}))
        if "email" in channels:
            results.append(send_email(settings, subject, body, settings.notification_recipients))
        return results

    return send


class Workflow(ABC):
    key: ClassVar[str]
    name: ClassVar[str]
    description: ClassVar[str]
    default_interval_seconds: ClassVar[int | None] = None
    default_params: ClassVar[dict[str, Any]] = {}
    max_attempts: ClassVar[int] = 3
    always_requires_approval: ClassVar[bool] = False
    default_enabled: ClassVar[bool] = True

    def requires_approval(self, params: dict[str, Any]) -> bool:
        return self.always_requires_approval

    def validate(self, params: dict[str, Any]) -> dict[str, Any]:
        unknown = set(params) - set(self.default_params)
        if unknown:
            raise WorkflowInputError(f"unknown parameter(s): {', '.join(sorted(unknown))}")
        return {**self.default_params, **params}

    @abstractmethod
    def run(self, ctx: WorkflowContext) -> dict[str, Any]: ...

    @classmethod
    def describe(cls) -> dict[str, Any]:
        return {
            "key": cls.key,
            "name": cls.name,
            "description": cls.description,
            "default_interval_seconds": cls.default_interval_seconds,
            "default_params": cls.default_params,
            "always_requires_approval": cls.always_requires_approval,
            "max_attempts": cls.max_attempts,
        }


# --------------------------------------------------------------------------- workflows


class IncidentReportWorkflow(Workflow):
    key = "incident_report"
    name = "Generate incident report"
    description = "Builds a Markdown closure/status report for one incident and stores it under Reports."
    default_params: ClassVar = {"incident_id": 0}

    def run(self, ctx: WorkflowContext) -> dict[str, Any]:
        incident = ctx.session.get(Incident, int(ctx.params["incident_id"]))
        if incident is None:
            raise WorkflowInputError("incident not found")
        content = incident_service.closure_report(incident)
        report = Report(
            kind="incident",
            title=f"INC-{incident.id:05d} {incident.title}"[:300],
            content_markdown=content,
            incident_id=incident.id,
            created_by=ctx.actor,
            includes_demo_data=incident.is_demo,
        )
        ctx.session.add(report)
        ctx.session.flush()
        incident_service.add_timeline(ctx.session, incident, "report", f"Report #{report.id} generated", ctx.actor)
        ctx.info(f"report #{report.id} generated ({len(content)} chars)")
        return {"report_id": report.id, "characters": len(content)}


class AlertGroupingWorkflow(Workflow):
    key = "alert_grouping"
    name = "Group related alerts"
    description = "Runs the correlation engine across all endpoints to attach or open incidents for related alerts."
    default_interval_seconds = 300

    def run(self, ctx: WorkflowContext) -> dict[str, Any]:
        endpoint_ids = ctx.session.scalars(
            select(Alert.endpoint_id).where(Alert.incident_id.is_(None), Alert.status == AlertStatus.OPEN).distinct()
        ).all()
        grouped: list[int] = []
        for eid in endpoint_ids:
            endpoint = ctx.session.get(Endpoint, eid) if eid else None
            if endpoint is None:
                continue
            incident = incident_service.correlate_endpoint(ctx.session, endpoint, ctx.now)
            if incident is not None:
                grouped.append(incident.id)
                ctx.info(f"{endpoint.hostname}: alerts grouped into incident #{incident.id}")
        return {"endpoints_checked": len(endpoint_ids), "incidents": sorted(set(grouped))}


class NotifyWorkflow(Workflow):
    key = "notify"
    name = "Send notification"
    description = (
        "Sends an incident summary (or a custom message) to the configured webhook/email. "
        "Requires approval because it sends data outside the platform."
    )
    default_params: ClassVar = {"incident_id": 0, "subject": "", "message": ""}
    always_requires_approval = True

    def run(self, ctx: WorkflowContext) -> dict[str, Any]:
        incident_id = int(ctx.params["incident_id"])
        if incident_id:
            incident = ctx.session.get(Incident, incident_id)
            if incident is None:
                raise WorkflowInputError("incident not found")
            subject = (
                ctx.params["subject"] or f"[Sentinel] INC-{incident.id:05d} {incident.severity.value}: {incident.title}"
            )
            body = ctx.params["message"] or incident_service.closure_report(incident)
            payload = {"incident": incident_service.incident_summary(incident)}
        else:
            if not ctx.params["subject"] or not ctx.params["message"]:
                raise WorkflowInputError("subject and message are required without an incident_id")
            subject, body, payload = ctx.params["subject"], ctx.params["message"], {}
        ctx.notify(subject[:200], body[:20000], payload)
        return {"notifications": ctx.notifications}


class EscalationWorkflow(Workflow):
    key = "escalate_critical"
    name = "Escalate critical incidents"
    description = (
        "Escalates open incidents at/above the configured severity that are still unassigned "
        "after the configured delay: marks them escalated, records it on the timeline and "
        "notifies the configured channels."
    )
    default_interval_seconds = 300
    default_params: ClassVar = {"notify": True}

    def run(self, ctx: WorkflowContext) -> dict[str, Any]:
        min_sev = Severity(runtime_settings.get(ctx.session, "escalation_min_severity"))
        delay = timedelta(minutes=runtime_settings.get(ctx.session, "escalation_unassigned_minutes"))
        candidates = ctx.session.scalars(
            select(Incident).where(
                Incident.status.in_(incident_service.OPEN_STATES),
                Incident.escalated.is_(False),
                Incident.assignee_id.is_(None),
                Incident.created_at <= ctx.now - delay,
            )
        ).all()
        escalated = []
        for inc in candidates:
            if inc.severity.rank < min_sev.rank:
                continue
            inc.escalated = True
            incident_service.add_timeline(
                ctx.session,
                inc,
                "escalation",
                f"Escalated: {inc.severity.value} incident unassigned for more than {int(delay.total_seconds() // 60)} min",
                ctx.actor,
            )
            escalated.append(inc.id)
            if ctx.params["notify"]:
                try:
                    ctx.notify(
                        f"[Sentinel ESCALATION] INC-{inc.id:05d} {inc.title}",
                        f"{inc.severity.value} incident unassigned since {inc.created_at.isoformat()}.\n\n{inc.description}",
                        {"incident": incident_service.incident_summary(inc), "escalation": True},
                    )
                except NotificationConfigError as exc:
                    ctx.info(f"notification skipped: {exc}")
        return {"escalated": escalated}


class HealthCheckWorkflow(Workflow):
    key = "endpoint_health_check"
    name = "Endpoint health check"
    description = (
        "Checks every enrolled endpoint's last heartbeat. Endpoints silent longer than the "
        "offline threshold raise an 'Endpoint stopped reporting' alert (once per outage)."
    )
    default_interval_seconds = 60

    def run(self, ctx: WorkflowContext) -> dict[str, Any]:
        cfg = load_rule_configs(ctx.session).get(EndpointOfflineRule.id)
        if cfg is not None and not cfg.enabled:
            return {"skipped": "rule disabled"}
        rule = EndpointOfflineRule(cfg.parameters if cfg else None, cfg.severity_override if cfg else None)
        threshold = timedelta(seconds=rule.params["offline_after_seconds"])
        online = offline = newly_offline = 0
        for ep in ctx.session.scalars(select(Endpoint).where(Endpoint.revoked.is_(False))):
            if ep.last_seen_at and ctx.now - ep.last_seen_at <= threshold:
                online += 1
                continue
            offline += 1
            if ep.offline_alerted:
                continue
            ep.offline_alerted = True
            newly_offline += 1
            silent = "never reported" if not ep.last_seen_at else f"last seen {ep.last_seen_at.isoformat()}"
            det = Detection(
                rule_id=rule.id,
                title=f"Endpoint offline: {ep.hostname}",
                severity=rule.severity,
                explanation=(
                    f"{ep.hostname} has not sent telemetry for more than "
                    f"{int(threshold.total_seconds())} seconds ({silent}). Monitoring of this host is "
                    "currently blind; confirm whether this was planned."
                ),
                evidence=[
                    {
                        "type": "heartbeat",
                        "last_seen_at": ep.last_seen_at.isoformat() if ep.last_seen_at else None,
                        "checked_at": ctx.now.isoformat(),
                    }
                ],
                dedup_key="offline",
                attributes={"hostname": ep.hostname},
            )
            process_detections(ctx.session, ep, [det], ctx.now)
            ctx.session.add(
                SecurityEventRecord(
                    endpoint_id=ep.id,
                    category="agent",
                    event_type="endpoint_offline",
                    severity=Severity.MEDIUM,
                    occurred_at=ctx.now,
                    received_at=ctx.now,
                    source="sentinel:health",
                    message=f"{ep.hostname} stopped reporting ({silent})",
                    is_demo=ep.is_demo,
                )
            )
            ctx.info(f"{ep.hostname} marked offline")
        return {"online": online, "offline": offline, "newly_offline": newly_offline}


class DailySummaryWorkflow(Workflow):
    key = "daily_summary"
    name = "Daily security summary"
    description = "Summarises the last 24 hours (alerts by severity/rule, incidents, endpoint health) into a report."
    default_interval_seconds = 86400
    default_params: ClassVar = {"hours": 24, "notify": False}

    def run(self, ctx: WorkflowContext) -> dict[str, Any]:
        hours = int(ctx.params["hours"])
        if not 1 <= hours <= 168:
            raise WorkflowInputError("hours must be between 1 and 168")
        since = ctx.now - timedelta(hours=hours)
        s = ctx.session
        alerts = s.scalars(select(Alert).where(Alert.first_seen_at >= since)).all()
        by_sev = Counter(a.severity.value for a in alerts)
        by_rule = Counter(a.rule_id for a in alerts)
        incidents_opened = s.scalar(select(func.count()).select_from(Incident).where(Incident.created_at >= since)) or 0
        incidents_open = (
            s.scalar(
                select(func.count()).select_from(Incident).where(Incident.status.in_(incident_service.OPEN_STATES))
            )
            or 0
        )
        incidents_closed = s.scalar(select(func.count()).select_from(Incident).where(Incident.closed_at >= since)) or 0
        endpoints = s.scalars(select(Endpoint).where(Endpoint.revoked.is_(False))).all()
        offline = [e.hostname for e in endpoints if e.offline_alerted]
        events = (
            s.scalar(
                select(func.count()).select_from(SecurityEventRecord).where(SecurityEventRecord.received_at >= since)
            )
            or 0
        )
        fim = (
            s.scalar(
                select(func.count()).select_from(FileIntegrityEvent).where(FileIntegrityEvent.detected_at >= since)
            )
            or 0
        )
        has_demo = any(a.is_demo for a in alerts) or any(e.is_demo for e in endpoints)
        lines = [
            f"# Daily Security Summary ({since:%Y-%m-%d %H:%M} to {ctx.now:%Y-%m-%d %H:%M} UTC)",
            "",
            *(["> Includes SIMULATED demo-lab data.", ""] if has_demo else []),
            "## At a glance",
            f"- Alerts raised: **{len(alerts)}** "
            + (
                f"({', '.join(f'{k}: {v}' for k, v in sorted(by_sev.items(), key=lambda kv: -Severity(kv[0]).rank))})"
                if alerts
                else ""
            ),
            f"- Incidents opened: **{incidents_opened}**, closed: **{incidents_closed}**, currently open: **{incidents_open}**",
            f"- Security events ingested: **{events}**; file integrity changes: **{fim}**",
            f"- Endpoints: **{len(endpoints)}** enrolled, **{len(offline)}** offline"
            + (f" ({', '.join(offline)})" if offline else ""),
            "",
            "## Alerts by rule",
            "| Rule | Count |",
            "|---|---|",
            *[f"| {r} | {c} |" for r, c in by_rule.most_common()],
            "",
            "## Highest-severity alerts",
            *[f"- [{a.severity.value}] #{a.id} {a.title}" for a in sorted(alerts, key=lambda a: -a.severity.rank)[:10]],
        ]
        content = "\n".join(lines) + "\n"
        report = Report(
            kind="daily_summary",
            title=f"Daily summary {ctx.now:%Y-%m-%d}",
            content_markdown=content,
            period_start=since,
            period_end=ctx.now,
            created_by=ctx.actor,
            includes_demo_data=has_demo,
        )
        s.add(report)
        s.flush()
        if ctx.params["notify"]:
            ctx.notify(f"[Sentinel] Daily summary {ctx.now:%Y-%m-%d}", content, {"report_id": report.id})
        ctx.info(f"daily summary report #{report.id}")
        return {"report_id": report.id, "alerts": len(alerts), "incidents_opened": incidents_opened}


class InactiveAgentsWorkflow(Workflow):
    key = "inactive_agents"
    name = "Identify inactive monitoring agents"
    description = (
        "Lists agents that have not reported for N days. Optionally revokes their keys; "
        "revocation requires approval and never touches the endpoint itself."
    )
    default_interval_seconds = 86400
    default_params: ClassVar = {"inactive_days": 7, "revoke": False}

    def requires_approval(self, params: dict[str, Any]) -> bool:
        return bool(params.get("revoke"))

    def run(self, ctx: WorkflowContext) -> dict[str, Any]:
        days = int(ctx.params["inactive_days"])
        if days < 1:
            raise WorkflowInputError("inactive_days must be >= 1")
        cutoff = ctx.now - timedelta(days=days)
        stale = [
            e
            for e in ctx.session.scalars(select(Endpoint).where(Endpoint.revoked.is_(False)))
            if (e.last_seen_at or e.enrolled_at) < cutoff
        ]
        revoked = []
        for ep in stale:
            ctx.info(f"{ep.hostname} inactive since {(ep.last_seen_at or ep.enrolled_at).isoformat()}")
            if ctx.params["revoke"]:
                ep.revoked = True
                revoked.append(ep.id)
        return {
            "inactive": [
                {
                    "id": e.id,
                    "hostname": e.hostname,
                    "last_seen_at": e.last_seen_at.isoformat() if e.last_seen_at else None,
                }
                for e in stale
            ],
            "revoked": revoked,
        }


class RetentionWorkflow(Workflow):
    key = "data_retention"
    name = "Apply data retention"
    description = (
        "Deletes telemetry older than the retention settings (events, metrics, FIM history, "
        "connection history, resolved unlinked alerts, audit logs past their retention)."
    )
    default_interval_seconds = 86400

    def run(self, ctx: WorkflowContext) -> dict[str, Any]:
        s, get = ctx.session, runtime_settings.get
        ev_cut = ctx.now - timedelta(days=get(s, "event_retention_days"))
        met_cut = ctx.now - timedelta(days=get(s, "metric_retention_days"))
        aud_cut = ctx.now - timedelta(days=get(s, "audit_retention_days"))
        al_cut = ctx.now - timedelta(days=get(s, "resolved_alert_retention_days"))
        deleted = {
            "events": delete_count(s, delete(SecurityEventRecord).where(SecurityEventRecord.received_at < ev_cut)),
            "fim_events": delete_count(s, delete(FileIntegrityEvent).where(FileIntegrityEvent.detected_at < ev_cut)),
            "connection_history": delete_count(
                s, delete(ConnectionHistory).where(ConnectionHistory.last_seen_at < ev_cut)
            ),
            "metric_samples": delete_count(s, delete(MetricSample).where(MetricSample.collected_at < met_cut)),
            "alerts": delete_count(
                s,
                delete(Alert).where(
                    Alert.status.in_([AlertStatus.RESOLVED, AlertStatus.FALSE_POSITIVE]),
                    Alert.incident_id.is_(None),
                    Alert.last_seen_at < al_cut,
                ),
            ),
            "audit_logs": delete_count(s, delete(AuditLog).where(AuditLog.at < aud_cut)),
        }
        ctx.info("deleted " + ", ".join(f"{k}={v}" for k, v in deleted.items()))
        return {"deleted": deleted}


class DemoHeartbeatWorkflow(Workflow):
    key = "demo_heartbeat"
    name = "Demo lab heartbeat (simulated)"
    description = (
        "Keeps the demo lab's healthy simulated hosts reporting through the normal ingest path so "
        "they do not all appear offline. demo-db-01 stays silent (outage scenario). Enabled only "
        "while demo data is loaded; never touches real endpoints."
    )
    default_interval_seconds = 120
    default_enabled = False

    def run(self, ctx: WorkflowContext) -> dict[str, Any]:
        from sentinel.server.demo.lab import demo_heartbeat  # demo lab imports this module

        hosts = demo_heartbeat(ctx.session, ctx.now)
        ctx.info(f"simulated telemetry for {', '.join(hosts) or 'no demo hosts'}")
        return {"hosts": hosts}


WORKFLOWS: dict[str, Workflow] = {
    w.key: w
    for w in [
        IncidentReportWorkflow(),
        AlertGroupingWorkflow(),
        NotifyWorkflow(),
        EscalationWorkflow(),
        HealthCheckWorkflow(),
        DailySummaryWorkflow(),
        InactiveAgentsWorkflow(),
        RetentionWorkflow(),
        DemoHeartbeatWorkflow(),
    ]
}
