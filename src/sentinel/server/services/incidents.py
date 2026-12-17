"""Incident lifecycle: creation, assignment, status transitions, notes, evidence, timeline,
correlation of alerts into incidents, and closure reports."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Sequence
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from sentinel.common.timeutil import utcnow
from sentinel.server.models import (
    Alert,
    AlertStatus,
    Endpoint,
    Incident,
    IncidentEvidence,
    IncidentNote,
    IncidentStatus,
    IncidentTimelineEntry,
    Severity,
    User,
)
from sentinel.server.realtime import queue_broadcast
from sentinel.server.services import settings as runtime_settings

S = IncidentStatus
TRANSITIONS: dict[IncidentStatus, set[IncidentStatus]] = {
    S.NEW: {S.TRIAGED, S.INVESTIGATING, S.RESOLVED, S.CLOSED},
    S.TRIAGED: {S.INVESTIGATING, S.RESOLVED, S.CLOSED},
    S.INVESTIGATING: {S.CONTAINED, S.RESOLVED},
    S.CONTAINED: {S.INVESTIGATING, S.RESOLVED},
    S.RESOLVED: {S.CLOSED, S.INVESTIGATING},
    S.CLOSED: {S.INVESTIGATING},  # re-open
}
OPEN_STATES = {S.NEW, S.TRIAGED, S.INVESTIGATING, S.CONTAINED}


class IncidentError(ValueError):
    pass


def _actor_name(actor: User | str) -> str:
    return actor.username if isinstance(actor, User) else actor


def add_timeline(
    session: Session, incident: Incident, kind: str, message: str, actor: User | str, at: datetime | None = None
) -> None:
    at = at or utcnow()
    entry = IncidentTimelineEntry(incident_id=incident.id, kind=kind, message=message, actor=_actor_name(actor), at=at)
    incident.timeline.append(entry)
    incident.updated_at = max(incident.updated_at or at, at)


def incident_summary(incident: Incident) -> dict[str, Any]:
    return {
        "id": incident.id,
        "title": incident.title,
        "severity": incident.severity.value,
        "status": incident.status.value,
        "assignee": incident.assignee.username if incident.assignee else None,
        "is_demo": incident.is_demo,
    }


def create_incident(
    session: Session,
    *,
    title: str,
    severity: Severity,
    actor: User | str,
    description: str = "",
    alerts: Sequence[Alert] = (),
    is_demo: bool = False,
    at: datetime | None = None,
) -> Incident:
    at = at or utcnow()
    incident = Incident(
        created_at=at,
        updated_at=at,
        title=title[:300],
        severity=severity,
        description=description,
        created_by_id=actor.id if isinstance(actor, User) else None,
        is_demo=is_demo or any(a.is_demo for a in alerts),
    )
    session.add(incident)
    session.flush()
    add_timeline(session, incident, "created", f"Incident created ({severity.value})", actor, at)
    if alerts:
        link_alerts(session, incident, alerts, actor, at)
    queue_broadcast(session, "incident.created", incident_summary(incident))
    return incident


def link_alerts(
    session: Session, incident: Incident, alerts: Sequence[Alert], actor: User | str, at: datetime | None = None
) -> int:
    linked = 0
    for alert in alerts:
        if alert.incident_id == incident.id:
            continue
        alert.incident_id = incident.id
        if alert.status is AlertStatus.OPEN:
            alert.status = AlertStatus.ACKNOWLEDGED
        linked += 1
        add_timeline(
            session,
            incident,
            "alert_linked",
            f"Alert #{alert.id} linked: [{alert.severity.value}] {alert.title}",
            actor,
            at,
        )
        if alert.severity.rank > incident.severity.rank:
            add_timeline(
                session,
                incident,
                "severity",
                f"Severity raised {incident.severity.value} -> {alert.severity.value} by alert #{alert.id}",
                actor,
                at,
            )
            incident.severity = alert.severity
    session.flush()
    session.refresh(incident, ["alerts"])
    return linked


def set_status(
    session: Session,
    incident: Incident,
    new_status: IncidentStatus,
    actor: User | str,
    *,
    resolution_summary: str = "",
    root_cause: str = "",
) -> None:
    if new_status == incident.status:
        return
    if new_status not in TRANSITIONS[incident.status]:
        raise IncidentError(f"cannot move incident from {incident.status.value} to {new_status.value}")
    if new_status in (S.RESOLVED, S.CLOSED):
        summary = resolution_summary or incident.resolution_summary
        if not summary.strip():
            raise IncidentError("a resolution summary is required to resolve or close an incident")
        incident.resolution_summary = summary
        incident.root_cause = root_cause or incident.root_cause
    now = utcnow()
    if new_status is S.RESOLVED:
        incident.resolved_at = now
    if new_status is S.CLOSED:
        incident.closed_at = now
        incident.resolved_at = incident.resolved_at or now
        for alert in incident.alerts:
            if alert.status in (AlertStatus.OPEN, AlertStatus.ACKNOWLEDGED):
                alert.status = AlertStatus.RESOLVED
                alert.resolved_at = now
    if new_status in OPEN_STATES:
        incident.closed_at = None
        incident.resolved_at = None
    add_timeline(session, incident, "status", f"Status {incident.status.value} -> {new_status.value}", actor)
    incident.status = new_status
    queue_broadcast(session, "incident.updated", incident_summary(incident))


def assign(session: Session, incident: Incident, assignee: User | None, actor: User | str) -> None:
    incident.assignee_id = assignee.id if assignee else None
    incident.assignee = assignee
    add_timeline(
        session,
        incident,
        "assignment",
        f"Assigned to {assignee.username}" if assignee else "Unassigned",
        actor,
    )
    queue_broadcast(session, "incident.updated", incident_summary(incident))


def add_note(session: Session, incident: Incident, body: str, actor: User) -> IncidentNote:
    note = IncidentNote(incident_id=incident.id, author_id=actor.id, author_name=actor.username, body=body)
    incident.notes.append(note)
    add_timeline(session, incident, "note", f"Note added by {actor.username}", actor)
    return note


def evidence_digest(content: str, data: dict[str, Any]) -> str:
    canonical = content + "\n" + json.dumps(data, sort_keys=True, default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def add_evidence(
    session: Session,
    incident: Incident,
    *,
    kind: str,
    title: str,
    content: str,
    data: dict[str, Any],
    actor: User | str,
) -> IncidentEvidence:
    item = IncidentEvidence(
        incident_id=incident.id,
        kind=kind,
        title=title,
        content=content,
        data=data,
        sha256=evidence_digest(content, data),
        added_by_id=actor.id if isinstance(actor, User) else None,
        added_by_name=_actor_name(actor),
    )
    incident.evidence.append(item)
    add_timeline(session, incident, "evidence", f"Evidence added: {title} (sha256 {item.sha256[:12]}…)", actor)
    return item


# --------------------------------------------------------------------------- correlation


def correlate_endpoint(session: Session, endpoint: Endpoint, now: datetime) -> Incident | None:
    """Group recent unlinked alerts on one endpoint into an incident.

    * If the endpoint already has an open incident, new medium+ alerts are attached to it.
    * Otherwise an incident is opened when there is a critical alert, or at least two
      different rules fired with at least one high-severity alert (multi-stage activity).
    """
    if not runtime_settings.get(session, "auto_create_incidents"):
        return None
    window = timedelta(minutes=runtime_settings.get(session, "correlation_window_minutes"))
    candidates = list(
        session.scalars(
            select(Alert).where(
                Alert.endpoint_id == endpoint.id,
                Alert.incident_id.is_(None),
                Alert.status.in_([AlertStatus.OPEN, AlertStatus.ACKNOWLEDGED]),
                Alert.last_seen_at >= now - window,
            )
        )
    )
    candidates = [a for a in candidates if a.severity.rank >= Severity.MEDIUM.rank]
    if not candidates:
        return None

    existing = session.scalars(
        select(Incident)
        .join(Alert, Alert.incident_id == Incident.id)
        .where(Alert.endpoint_id == endpoint.id, Incident.status.in_(OPEN_STATES))
        .order_by(Incident.created_at.desc())
        .limit(1)
    ).first()
    if existing is not None:
        link_alerts(session, existing, candidates, "correlation-engine", now)
        return existing

    max_sev = max(candidates, key=lambda a: a.severity.rank).severity
    distinct_rules = {a.rule_id for a in candidates}
    qualifies = max_sev is Severity.CRITICAL or (len(distinct_rules) >= 2 and max_sev.rank >= Severity.HIGH.rank)
    if not qualifies:
        return None
    lead = max(candidates, key=lambda a: (a.severity.rank, a.last_seen_at))
    others = len(candidates) - 1
    title = f"{endpoint.hostname}: {lead.title}" + (f" (+{others} related alert{'s' * (others > 1)})" if others else "")
    title = title[:200]
    description = (
        f"Opened automatically: {len(candidates)} alert(s) from {len(distinct_rules)} rule(s) on "
        f"{endpoint.hostname} within {int(window.total_seconds() // 60)} minutes "
        f"(highest severity: {max_sev.value})."
    )
    return create_incident(
        session,
        title=title,
        severity=max_sev,
        actor="correlation-engine",
        description=description,
        alerts=candidates,
        is_demo=endpoint.is_demo,
        at=now,
    )


# --------------------------------------------------------------------------- reporting


def closure_report(incident: Incident) -> str:
    def ts(value: datetime | None) -> str:
        return value.strftime("%Y-%m-%d %H:%M UTC") if value else "-"

    duration = ""
    if incident.resolved_at:
        hours = (incident.resolved_at - incident.created_at).total_seconds() / 3600
        duration = f"{hours:.1f} hours"
    lines = [
        f"# Incident Report: INC-{incident.id:05d}",
        "",
        *(["> SIMULATED DATA: generated by the Sentinel demo lab.", ""] if incident.is_demo else []),
        "| Field | Value |",
        "|---|---|",
        f"| Title | {incident.title} |",
        f"| Severity | {incident.severity.value} |",
        f"| Status | {incident.status.value} |",
        f"| Assignee | {incident.assignee.username if incident.assignee else 'unassigned'} |",
        f"| Opened | {ts(incident.created_at)} |",
        f"| Resolved | {ts(incident.resolved_at)} |",
        f"| Closed | {ts(incident.closed_at)} |",
        f"| Time to resolve | {duration or '-'} |",
        "",
        "## Summary",
        incident.description or "_No description._",
        "",
        "## Related alerts",
    ]
    if incident.alerts:
        lines += ["| # | Severity | Rule | Title | ATT&CK | Occurrences |", "|---|---|---|---|---|---|"]
        for a in incident.alerts:
            mitre = ", ".join(t["id"] for t in a.mitre) or "-"
            lines.append(f"| {a.id} | {a.severity.value} | {a.rule_id} | {a.title} | {mitre} | {a.occurrence_count} |")
        lines += ["", "### Why these alerts fired"]
        lines += [f"- **#{a.id}**: {a.explanation}" for a in incident.alerts]
    else:
        lines.append("_None linked._")
    lines += ["", "## Evidence"]
    if incident.evidence:
        lines += [f"- {e.title} ({e.kind}, added by {e.added_by_name}, sha256 `{e.sha256}`)" for e in incident.evidence]
    else:
        lines.append("_None collected._")
    lines += ["", "## Investigation notes"]
    lines += [f"- {ts(n.created_at)} **{n.author_name}**: {n.body}" for n in incident.notes] or ["_None._"]
    lines += ["", "## Timeline", "| Time | Actor | Event |", "|---|---|---|"]
    lines += [f"| {ts(t.at)} | {t.actor} | {t.message} |" for t in incident.timeline]
    lines += [
        "",
        "## Root cause",
        incident.root_cause or "_Not recorded._",
        "",
        "## Resolution",
        incident.resolution_summary or "_Not resolved._",
        "",
    ]
    return "\n".join(lines)
