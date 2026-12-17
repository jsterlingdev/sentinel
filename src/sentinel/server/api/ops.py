"""Overview, automation, reports, audit log, settings, AI assistant and demo lab endpoints."""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import PlainTextResponse
from sqlalchemy import func, select

from sentinel.common.timeutil import utcnow
from sentinel.server import audit
from sentinel.server.api.common import DemoFilter, PageNum, PageSize, endpoint_status, get_or_404, paginate
from sentinel.server.api.deps import AppSettings, CurrentUser, DbSession, client_ip, require
from sentinel.server.api.schemas import (
    AssistantAsk,
    AuditOut,
    Page,
    ReportOut,
    ReportSummaryOut,
    RunOut,
    RunRequest,
    SettingsPatch,
    WorkflowUpdate,
)
from sentinel.server.assistant import service as assistant
from sentinel.server.assistant.providers import ProviderError, build_provider
from sentinel.server.automation import engine as automation
from sentinel.server.automation.notifications import configured_channels
from sentinel.server.automation.workflows import WORKFLOWS
from sentinel.server.models import (
    Alert,
    AlertStatus,
    AuditLog,
    AutomationRun,
    Endpoint,
    FileIntegrityEvent,
    Incident,
    Report,
    RunStatus,
    SecurityEventRecord,
    Severity,
    User,
)
from sentinel.server.rbac import Permission
from sentinel.server.services import incidents as incident_service
from sentinel.server.services import settings as runtime_settings

router = APIRouter()
Reader = Annotated[User, Depends(require(Permission.READ))]


# --------------------------------------------------------------------------- overview


def _demo_clause(column: Any, demo: str) -> list[Any]:
    if demo == "real":
        return [column.is_(False)]
    if demo == "demo":
        return [column.is_(True)]
    return []


@router.get("/overview", tags=["overview"])
def overview(_: Reader, session: DbSession, settings: AppSettings, demo: DemoFilter = "all") -> dict[str, Any]:
    """Every number here is computed from stored data; nothing is hard-coded."""
    now = utcnow()
    day = now - timedelta(hours=24)
    endpoints = session.scalars(select(Endpoint).where(*_demo_clause(Endpoint.is_demo, demo))).all()
    statuses: dict[str, int] = {}
    for ep in endpoints:
        s = endpoint_status(ep, settings.agent_offline_after_seconds)
        statuses[s] = statuses.get(s, 0) + 1
    active = [AlertStatus.OPEN, AlertStatus.ACKNOWLEDGED]
    alert_filter = _demo_clause(Alert.is_demo, demo)
    by_sev = dict(
        session.execute(
            select(Alert.severity, func.count()).where(Alert.status.in_(active), *alert_filter).group_by(Alert.severity)
        ).all()
    )
    by_rule = session.execute(
        select(Alert.rule_id, func.count())
        .where(Alert.first_seen_at >= now - timedelta(days=7), *alert_filter)
        .group_by(Alert.rule_id)
        .order_by(func.count().desc())
        .limit(8)
    ).all()
    mitre_counter: dict[str, dict[str, Any]] = {}
    for (mitre,) in session.execute(
        select(Alert.mitre).where(Alert.first_seen_at >= now - timedelta(days=7), *alert_filter)
    ).all():
        for t in mitre or []:
            entry = mitre_counter.setdefault(
                t["id"], {"id": t["id"], "name": t["name"], "tactic": t["tactic"], "count": 0}
            )
            entry["count"] += 1
    # Hourly alert histogram for the last 24h.
    recent = session.scalars(select(Alert.first_seen_at).where(Alert.first_seen_at >= day, *alert_filter)).all()
    buckets = [0] * 24
    for ts in recent:
        idx = int((ts - day).total_seconds() // 3600)
        if 0 <= idx < 24:
            buckets[idx] += 1
    inc_filter = _demo_clause(Incident.is_demo, demo)
    open_incidents = (
        session.scalar(
            select(func.count())
            .select_from(Incident)
            .where(Incident.status.in_(incident_service.OPEN_STATES), *inc_filter)
        )
        or 0
    )
    resolved = session.execute(
        select(Incident.created_at, Incident.resolved_at).where(
            Incident.resolved_at.is_not(None), Incident.resolved_at >= now - timedelta(days=30), *inc_filter
        )
    ).all()
    durations = [(r - c).total_seconds() for c, r in resolved if r is not None]
    mttr_hours = (sum(durations) / len(durations) / 3600) if durations else None
    ev_filter = _demo_clause(SecurityEventRecord.is_demo, demo)
    events_24h = (
        session.scalar(
            select(func.count())
            .select_from(SecurityEventRecord)
            .where(SecurityEventRecord.received_at >= day, *ev_filter)
        )
        or 0
    )
    fim_24h = (
        session.scalar(
            select(func.count())
            .select_from(FileIntegrityEvent)
            .where(FileIntegrityEvent.detected_at >= day, *_demo_clause(FileIntegrityEvent.is_demo, demo))
        )
        or 0
    )
    demo_present = session.scalar(select(func.count()).select_from(Endpoint).where(Endpoint.is_demo.is_(True))) or 0
    return {
        "generated_at": now.isoformat(),
        "filter": demo,
        "demo_data_present": demo_present > 0,
        "endpoints": {"total": len(endpoints), **statuses},
        "active_alerts": {s.value: by_sev.get(s, 0) for s in Severity},
        "alerts_by_rule_7d": [{"rule_id": r, "count": c} for r, c in by_rule],
        "mitre_7d": sorted(mitre_counter.values(), key=lambda x: -x["count"])[:12],
        "alerts_last_24h_hourly": buckets,
        "open_incidents": open_incidents,
        "mttr_hours_30d": round(mttr_hours, 1) if mttr_hours is not None else None,
        "events_24h": events_24h,
        "fim_changes_24h": fim_24h,
        "pending_approvals": automation.pending_approval_count(session),
    }


# --------------------------------------------------------------------------- automation


@router.get("/automation/workflows", tags=["automation"])
def list_workflows(_: Reader, session: DbSession) -> list[dict[str, Any]]:
    out = []
    for key, wf in WORKFLOWS.items():
        cfg = automation.get_config(session, key)
        last = session.scalars(
            select(AutomationRun)
            .where(AutomationRun.workflow_key == key)
            .order_by(AutomationRun.created_at.desc())
            .limit(1)
        ).first()
        out.append(
            wf.describe()
            | {
                "enabled": cfg.enabled,
                "interval_seconds": cfg.interval_seconds,
                "parameters": {**wf.default_params, **cfg.parameters},
                "last_run": RunOut.model_validate(last).model_dump(mode="json") if last else None,
            }
        )
    return out


@router.patch("/automation/workflows/{key}", tags=["automation"])
def update_workflow(
    key: str,
    body: WorkflowUpdate,
    user: Annotated[User, Depends(require(Permission.AUTOMATION_MANAGE))],
    session: DbSession,
    request: Request,
) -> dict[str, Any]:
    wf = WORKFLOWS.get(key)
    if wf is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "workflow not found")
    cfg = automation.get_config(session, key)
    if body.enabled is not None:
        cfg.enabled = body.enabled
    if body.interval_seconds is not None:
        cfg.interval_seconds = body.interval_seconds
    if body.parameters is not None:
        try:
            wf.validate(body.parameters)
        except ValueError as exc:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from exc
        cfg.parameters = body.parameters
    cfg.updated_at = utcnow()
    audit.record(
        session,
        action="automation.configure",
        actor=user,
        target_type="workflow",
        target_id=key,
        ip_address=client_ip(request),
        details=body.model_dump(exclude_none=True),
    )
    session.flush()
    return next(w for w in list_workflows(user, session) if w["key"] == key)


@router.post("/automation/workflows/{key}/run", response_model=RunOut, status_code=201, tags=["automation"])
def run_workflow(
    key: str,
    body: RunRequest,
    user: Annotated[User, Depends(require(Permission.AUTOMATION_RUN))],
    session: DbSession,
    settings: AppSettings,
    request: Request,
) -> AutomationRun:
    try:
        run = automation.request_run(
            session, key, params=body.parameters, trigger="manual", dry_run=body.dry_run, requested_by=user
        )
    except automation.AutomationError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from exc
    audit.record(
        session,
        action="automation.request",
        actor=user,
        target_type="automation_run",
        target_id=run.id,
        ip_address=client_ip(request),
        details={"workflow": key, "dry_run": body.dry_run, "status": run.status.value},
    )
    if run.status is RunStatus.QUEUED:
        automation.execute_run(session, run, settings)
    return run


@router.get("/automation/runs", response_model=Page[RunOut], tags=["automation"])
def list_runs(
    _: Reader,
    session: DbSession,
    page: PageNum = 1,
    page_size: PageSize = 50,
    workflow_key: str = "",
    status_filter: Annotated[str, Query(alias="status")] = "",
) -> Page[RunOut]:
    stmt = select(AutomationRun).order_by(AutomationRun.created_at.desc(), AutomationRun.id.desc())
    if workflow_key:
        stmt = stmt.where(AutomationRun.workflow_key == workflow_key)
    if status_filter:
        try:
            stmt = stmt.where(AutomationRun.status == RunStatus(status_filter))
        except ValueError as exc:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "invalid status") from exc
    items, total = paginate(session, stmt, page, page_size)
    return Page(items=[RunOut.model_validate(i) for i in items], total=total, page=page, page_size=page_size)


@router.post("/automation/runs/{run_id}/{decision}", response_model=RunOut, tags=["automation"])
def decide_run(
    run_id: int,
    decision: str,
    user: Annotated[User, Depends(require(Permission.AUTOMATION_APPROVE))],
    session: DbSession,
    settings: AppSettings,
) -> AutomationRun:
    if decision not in ("approve", "reject"):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "unknown action")
    run = get_or_404(session, AutomationRun, run_id, "run")
    try:
        automation.approve_run(session, run, user, decision == "approve")
    except automation.AutomationError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
    if run.status is RunStatus.QUEUED:
        automation.execute_run(session, run, settings)
    return run


# --------------------------------------------------------------------------- reports


@router.get("/reports", response_model=Page[ReportSummaryOut], tags=["reports"])
def list_reports(
    _: Reader, session: DbSession, page: PageNum = 1, page_size: PageSize = 50, kind: str = ""
) -> Page[ReportSummaryOut]:
    stmt = select(Report).order_by(Report.created_at.desc())
    if kind:
        stmt = stmt.where(Report.kind == kind)
    items, total = paginate(session, stmt, page, page_size)
    return Page(items=[ReportSummaryOut.model_validate(i) for i in items], total=total, page=page, page_size=page_size)


@router.get("/reports/{report_id}", response_model=ReportOut, tags=["reports"])
def get_report(report_id: int, _: Reader, session: DbSession) -> Report:
    return get_or_404(session, Report, report_id, "report")


@router.get("/reports/{report_id}/download", response_class=PlainTextResponse, tags=["reports"])
def download_report(report_id: int, _: Reader, session: DbSession) -> PlainTextResponse:
    report = get_or_404(session, Report, report_id, "report")
    return PlainTextResponse(
        report.content_markdown,
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="sentinel-report-{report.id}.md"'},
    )


# --------------------------------------------------------------------------- audit


@router.get("/audit", response_model=Page[AuditOut], tags=["audit"])
def list_audit(
    _: Annotated[User, Depends(require(Permission.AUDIT_READ))],
    session: DbSession,
    page: PageNum = 1,
    page_size: PageSize = 50,
    action: str = "",
    actor: str = "",
    outcome: str = "",
    since: datetime | None = None,
) -> Page[AuditOut]:
    stmt = select(AuditLog).order_by(AuditLog.at.desc(), AuditLog.id.desc())
    if action:
        stmt = stmt.where(AuditLog.action.startswith(action[:64]))
    if actor:
        stmt = stmt.where(AuditLog.actor == actor[:64])
    if outcome:
        stmt = stmt.where(AuditLog.outcome == outcome[:16])
    if since:
        stmt = stmt.where(AuditLog.at >= since)
    items, total = paginate(session, stmt, page, page_size)
    return Page(items=[AuditOut.model_validate(i) for i in items], total=total, page=page, page_size=page_size)


# --------------------------------------------------------------------------- settings


@router.get("/settings", tags=["settings"])
def get_settings(_: Reader, session: DbSession, settings: AppSettings) -> dict[str, Any]:
    specs = runtime_settings.SPECS
    return {
        "runtime": [
            {
                "key": k,
                "value": v,
                "default": specs[k].default,
                "description": specs[k].description,
                "minimum": specs[k].minimum,
                "maximum": specs[k].maximum,
                "choices": specs[k].choices,
            }
            for k, v in runtime_settings.get_all(session).items()
        ],
        # Environment configuration: secrets are reported only as configured / not configured.
        "environment": {
            "environment": settings.environment,
            "database": settings.database_url.split(":", 1)[0],
            "access_token_minutes": settings.access_token_minutes,
            "agent_offline_after_seconds": settings.agent_offline_after_seconds,
            "scheduler_enabled": settings.scheduler_enabled,
            "demo_mode": settings.demo_mode,
            "notification_channels": configured_channels(settings),
            "ai_provider": settings.ai_provider,
            "ai_configured": settings.ai_enabled,
            "smtp_configured": bool(settings.smtp_host),
            "webhook_configured": bool(settings.webhook_url),
            "webhook_signing": bool(settings.webhook_secret.get_secret_value()),
        },
    }


@router.patch("/settings", tags=["settings"])
def patch_settings(
    body: SettingsPatch,
    user: Annotated[User, Depends(require(Permission.SETTINGS_MANAGE))],
    session: DbSession,
    settings: AppSettings,
    request: Request,
) -> dict[str, Any]:
    try:
        for key, value in body.values.items():
            runtime_settings.set_value(session, key, value, user.username)
    except runtime_settings.SettingsError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from exc
    audit.record(
        session,
        action="settings.update",
        actor=user,
        target_type="settings",
        ip_address=client_ip(request),
        details=body.values,
    )
    session.flush()
    return get_settings(user, session, settings)


# --------------------------------------------------------------------------- assistant


@router.get("/assistant/status", tags=["assistant"])
def assistant_status(_: CurrentUser, settings: AppSettings) -> dict[str, Any]:
    return {
        "provider": settings.ai_provider if settings.ai_enabled else "offline",
        "ai_enabled": settings.ai_enabled,
        "model": settings.ai_model or ("claude-opus-5-5" if settings.ai_provider == "anthropic" else None),
    }


@router.post("/assistant/ask", tags=["assistant"])
def assistant_ask(
    body: AssistantAsk,
    user: Annotated[User, Depends(require(Permission.ASSISTANT_USE))],
    session: DbSession,
    settings: AppSettings,
    request: Request,
) -> dict[str, Any]:
    from sentinel.server.api.deps import enforce_rate_limit

    enforce_rate_limit(request, f"assistant:{user.id}", 20)
    try:
        provider = build_provider(settings)
        result = assistant.answer(session, assistant.AssistantRequest(**body.model_dump()), provider)
    except assistant.AssistantInputError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from exc
    except ProviderError as exc:
        audit.record(
            session,
            action="assistant.ask",
            actor=user,
            outcome="failure",
            ip_address=client_ip(request),
            details={"task": body.task, "error": str(exc)},
        )
        session.commit()
        raise HTTPException(status.HTTP_502_BAD_GATEWAY, str(exc)) from exc
    audit.record(
        session,
        action="assistant.ask",
        actor=user,
        ip_address=client_ip(request),
        details={
            "task": body.task,
            "provider": result.provider,
            "data_sent_externally": result.data_sent,
            "redactions": result.redactions,
            "injection_warnings": len(result.injection_warnings),
        },
    )
    return result.__dict__


# --------------------------------------------------------------------------- demo


@router.post("/demo/seed", tags=["demo"])
def demo_seed(
    user: Annotated[User, Depends(require(Permission.DEMO_MANAGE))],
    session: DbSession,
    settings: AppSettings,
    request: Request,
    seed: int = 1337,
) -> dict[str, Any]:
    from sentinel.server.demo.lab import seed_demo

    result = seed_demo(session, settings, seed=seed)
    audit.record(session, action="demo.seed", actor=user, ip_address=client_ip(request), details={"seed": seed})
    return result


@router.delete("/demo", tags=["demo"])
def demo_reset(
    user: Annotated[User, Depends(require(Permission.DEMO_MANAGE))], session: DbSession, request: Request
) -> dict[str, int]:
    from sentinel.server.demo.lab import reset_demo_data

    counts = reset_demo_data(session)
    audit.record(session, action="demo.reset", actor=user, ip_address=client_ip(request), details=counts)
    return counts
