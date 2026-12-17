"""Incident management endpoints."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import PlainTextResponse
from sqlalchemy import func, or_, select
from sqlalchemy.orm import object_session

from sentinel.server import audit
from sentinel.server.api.alerts import alert_out
from sentinel.server.api.common import DemoFilter, PageNum, PageSize, apply_demo_filter, get_or_404, like_term, paginate
from sentinel.server.api.deps import DbSession, client_ip, require
from sentinel.server.api.schemas import (
    EvidenceCreate,
    EvidenceOut,
    IncidentAssign,
    IncidentCreate,
    IncidentOut,
    IncidentStatusChange,
    IncidentSummaryOut,
    IncidentUpdate,
    LinkAlerts,
    NoteCreate,
    NoteOut,
    Page,
    TimelineOut,
)
from sentinel.server.models import Alert, Incident, IncidentEvidence, IncidentNote, IncidentStatus, Severity, User
from sentinel.server.rbac import Permission
from sentinel.server.services import incidents as svc

router = APIRouter(prefix="/incidents", tags=["incidents"])
Reader = Annotated[User, Depends(require(Permission.READ))]
Writer = Annotated[User, Depends(require(Permission.INCIDENT_WRITE))]


def _summary(inc: Incident, alert_count: int | None = None) -> IncidentSummaryOut:
    out = IncidentSummaryOut.model_validate(inc)
    out.assignee_name = inc.assignee.username if inc.assignee else None
    out.alert_count = alert_count if alert_count is not None else len(inc.alerts)
    return out


def _detail(inc: Incident) -> IncidentOut:
    session = object_session(inc)
    if session is not None:
        session.flush()  # assign ids to timeline/notes added in this request
    data = _summary(inc).model_dump()
    return IncidentOut(
        **data,
        description=inc.description,
        resolution_summary=inc.resolution_summary,
        root_cause=inc.root_cause,
        alerts=[alert_out(a) for a in inc.alerts],
        notes=[NoteOut.model_validate(n) for n in inc.notes],
        evidence=[EvidenceOut.model_validate(e) for e in inc.evidence],
        timeline=[TimelineOut.model_validate(t) for t in inc.timeline],
    )


@router.get("", response_model=Page[IncidentSummaryOut])
def list_incidents(
    _: Reader,
    session: DbSession,
    page: PageNum = 1,
    page_size: PageSize = 25,
    status_filter: Annotated[str, Query(alias="status")] = "",
    severity: Severity | None = None,
    assignee_id: int | None = None,
    q: str = "",
    demo: DemoFilter = "all",
) -> Page[IncidentSummaryOut]:
    stmt = select(Incident).order_by(Incident.created_at.desc())
    stmt = apply_demo_filter(stmt, Incident.is_demo, demo)
    if status_filter == "open":
        stmt = stmt.where(Incident.status.in_(svc.OPEN_STATES))
    elif status_filter:
        try:
            stmt = stmt.where(Incident.status == IncidentStatus(status_filter))
        except ValueError as exc:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "invalid status") from exc
    if severity:
        stmt = stmt.where(Incident.severity == severity)
    if assignee_id is not None:
        stmt = stmt.where(Incident.assignee_id == assignee_id)
    if q:
        term = like_term(q)
        stmt = stmt.where(or_(Incident.title.ilike(term, escape="\\"), Incident.description.ilike(term, escape="\\")))
    items, total = paginate(session, stmt, page, page_size)
    counts = dict(
        session.execute(
            select(Alert.incident_id, func.count())
            .where(Alert.incident_id.in_([i.id for i in items]))
            .group_by(Alert.incident_id)
        ).all()
    )
    return Page(items=[_summary(i, counts.get(i.id, 0)) for i in items], total=total, page=page, page_size=page_size)


@router.post("", response_model=IncidentOut, status_code=201)
def create_incident(body: IncidentCreate, user: Writer, session: DbSession, request: Request) -> IncidentOut:
    alerts = list(session.scalars(select(Alert).where(Alert.id.in_(body.alert_ids)))) if body.alert_ids else []
    if len(alerts) != len(set(body.alert_ids)):
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "one or more alerts do not exist")
    inc = svc.create_incident(
        session, title=body.title, severity=body.severity, actor=user, description=body.description, alerts=alerts
    )
    audit.record(
        session,
        action="incident.create",
        actor=user,
        target_type="incident",
        target_id=inc.id,
        ip_address=client_ip(request),
        details={"alerts": body.alert_ids},
    )
    return _detail(inc)


@router.get("/{incident_id}", response_model=IncidentOut)
def get_incident(incident_id: int, _: Reader, session: DbSession) -> IncidentOut:
    return _detail(get_or_404(session, Incident, incident_id, "incident"))


@router.patch("/{incident_id}", response_model=IncidentOut)
def update_incident(
    incident_id: int, body: IncidentUpdate, user: Writer, session: DbSession, request: Request
) -> IncidentOut:
    inc = get_or_404(session, Incident, incident_id, "incident")
    changes: dict[str, str] = {}
    if body.title is not None and body.title != inc.title:
        inc.title, changes["title"] = body.title, body.title
    if body.description is not None:
        inc.description = body.description
        changes["description"] = "updated"
    if body.severity is not None and body.severity != inc.severity:
        svc.add_timeline(session, inc, "severity", f"Severity {inc.severity.value} -> {body.severity.value}", user)
        changes["severity"] = f"{inc.severity.value}->{body.severity.value}"
        inc.severity = body.severity
    audit.record(
        session,
        action="incident.update",
        actor=user,
        target_type="incident",
        target_id=inc.id,
        ip_address=client_ip(request),
        details=changes,
    )
    return _detail(inc)


@router.post("/{incident_id}/status", response_model=IncidentOut)
def change_status(
    incident_id: int, body: IncidentStatusChange, user: Writer, session: DbSession, request: Request
) -> IncidentOut:
    inc = get_or_404(session, Incident, incident_id, "incident")
    old = inc.status
    try:
        svc.set_status(
            session, inc, body.status, user, resolution_summary=body.resolution_summary, root_cause=body.root_cause
        )
    except svc.IncidentError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
    audit.record(
        session,
        action="incident.status",
        actor=user,
        target_type="incident",
        target_id=inc.id,
        ip_address=client_ip(request),
        details={"from": old.value, "to": body.status.value},
    )
    return _detail(inc)


@router.post("/{incident_id}/assign", response_model=IncidentOut)
def assign(incident_id: int, body: IncidentAssign, user: Writer, session: DbSession, request: Request) -> IncidentOut:
    inc = get_or_404(session, Incident, incident_id, "incident")
    assignee = None
    if body.assignee_id is not None:
        assignee = get_or_404(session, User, body.assignee_id, "user")
        if not assignee.is_active:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "cannot assign to an inactive user")
    svc.assign(session, inc, assignee, user)
    audit.record(
        session,
        action="incident.assign",
        actor=user,
        target_type="incident",
        target_id=inc.id,
        ip_address=client_ip(request),
        details={"assignee": assignee.username if assignee else None},
    )
    return _detail(inc)


@router.post("/{incident_id}/notes", response_model=NoteOut, status_code=201)
def add_note(incident_id: int, body: NoteCreate, user: Writer, session: DbSession) -> IncidentNote:
    inc = get_or_404(session, Incident, incident_id, "incident")
    note = svc.add_note(session, inc, body.body, user)
    session.flush()
    return note


@router.post("/{incident_id}/evidence", response_model=EvidenceOut, status_code=201)
def add_evidence(
    incident_id: int, body: EvidenceCreate, user: Writer, session: DbSession, request: Request
) -> IncidentEvidence:
    inc = get_or_404(session, Incident, incident_id, "incident")
    if len(str(body.data)) > 50_000:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "evidence data too large")
    item = svc.add_evidence(
        session, inc, kind=body.kind, title=body.title, content=body.content, data=body.data, actor=user
    )
    session.flush()
    audit.record(
        session,
        action="incident.evidence",
        actor=user,
        target_type="incident",
        target_id=inc.id,
        ip_address=client_ip(request),
        details={"title": body.title, "sha256": item.sha256},
    )
    return item


@router.post("/{incident_id}/alerts", response_model=IncidentOut)
def link_alerts(incident_id: int, body: LinkAlerts, user: Writer, session: DbSession) -> IncidentOut:
    inc = get_or_404(session, Incident, incident_id, "incident")
    alerts = list(session.scalars(select(Alert).where(Alert.id.in_(body.alert_ids))))
    svc.link_alerts(session, inc, alerts, user)
    return _detail(inc)


@router.get("/{incident_id}/report", response_class=PlainTextResponse)
def incident_report(incident_id: int, _: Reader, session: DbSession) -> PlainTextResponse:
    inc = get_or_404(session, Incident, incident_id, "incident")
    return PlainTextResponse(
        svc.closure_report(inc),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="INC-{inc.id:05d}.md"'},
    )
