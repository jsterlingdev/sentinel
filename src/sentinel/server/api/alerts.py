"""Events, alerts, detection rules and suppressions."""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import func, or_, select

from sentinel.common.timeutil import utcnow
from sentinel.server import audit
from sentinel.server.api.common import DemoFilter, PageNum, PageSize, apply_demo_filter, get_or_404, like_term, paginate
from sentinel.server.api.deps import DbSession, client_ip, require
from sentinel.server.api.schemas import (
    AlertOut,
    AlertStatusUpdate,
    EventOut,
    Page,
    RuleUpdate,
    SuppressionOut,
    SuppressRequest,
)
from sentinel.server.detection.base import validate_params
from sentinel.server.detection.rules import RULES
from sentinel.server.models import (
    Alert,
    AlertStatus,
    DetectionRuleConfig,
    Endpoint,
    SecurityEventRecord,
    Severity,
    Suppression,
    User,
)
from sentinel.server.rbac import Permission

router = APIRouter()
Reader = Annotated[User, Depends(require(Permission.READ))]
Triage = Annotated[User, Depends(require(Permission.ALERT_TRIAGE))]
RuleAdmin = Annotated[User, Depends(require(Permission.RULE_MANAGE))]
SuppressionAdmin = Annotated[User, Depends(require(Permission.SUPPRESSION_MANAGE))]


def alert_out(a: Alert) -> AlertOut:
    out = AlertOut.model_validate(a)
    out.hostname = a.endpoint.hostname if a.endpoint else None
    return out


# --------------------------------------------------------------------------- events


@router.get("/events", response_model=Page[EventOut], tags=["events"])
def list_events(
    _: Reader,
    session: DbSession,
    page: PageNum = 1,
    page_size: PageSize = 50,
    category: str = "",
    severity: Severity | None = None,
    endpoint_id: str = "",
    q: str = "",
    since: datetime | None = None,
    demo: DemoFilter = "all",
) -> Page[EventOut]:
    stmt = select(SecurityEventRecord).order_by(SecurityEventRecord.received_at.desc(), SecurityEventRecord.id.desc())
    stmt = apply_demo_filter(stmt, SecurityEventRecord.is_demo, demo)
    if category:
        stmt = stmt.where(SecurityEventRecord.category == category)
    if severity:
        stmt = stmt.where(SecurityEventRecord.severity == severity)
    if endpoint_id:
        stmt = stmt.where(SecurityEventRecord.endpoint_id == endpoint_id)
    if since:
        stmt = stmt.where(SecurityEventRecord.received_at >= since)
    if q:
        term = like_term(q)
        stmt = stmt.where(
            or_(
                SecurityEventRecord.message.ilike(term, escape="\\"),
                SecurityEventRecord.username.ilike(term, escape="\\"),
                SecurityEventRecord.source_ip.ilike(term, escape="\\"),
            )
        )
    items, total = paginate(session, stmt, page, page_size)
    return Page(items=[EventOut.model_validate(i) for i in items], total=total, page=page, page_size=page_size)


# --------------------------------------------------------------------------- alerts


@router.get("/alerts", response_model=Page[AlertOut], tags=["alerts"])
def list_alerts(
    _: Reader,
    session: DbSession,
    page: PageNum = 1,
    page_size: PageSize = 50,
    status_filter: Annotated[str, Query(alias="status")] = "",
    severity: Severity | None = None,
    rule_id: str = "",
    endpoint_id: str = "",
    q: str = "",
    incident_id: int | None = None,
    demo: DemoFilter = "all",
) -> Page[AlertOut]:
    stmt = select(Alert).order_by(Alert.last_seen_at.desc())
    stmt = apply_demo_filter(stmt, Alert.is_demo, demo)
    if status_filter == "active":
        stmt = stmt.where(Alert.status.in_([AlertStatus.OPEN, AlertStatus.ACKNOWLEDGED]))
    elif status_filter:
        try:
            stmt = stmt.where(Alert.status == AlertStatus(status_filter))
        except ValueError as exc:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "invalid status") from exc
    if severity:
        stmt = stmt.where(Alert.severity == severity)
    if rule_id:
        stmt = stmt.where(Alert.rule_id == rule_id)
    if endpoint_id:
        stmt = stmt.where(Alert.endpoint_id == endpoint_id)
    if incident_id is not None:
        stmt = stmt.where(Alert.incident_id == incident_id)
    if q:
        term = like_term(q)
        stmt = stmt.outerjoin(Endpoint, Alert.endpoint_id == Endpoint.id).where(
            or_(Alert.title.ilike(term, escape="\\"), Endpoint.hostname.ilike(term, escape="\\"))
        )
    items, total = paginate(session, stmt, page, page_size)
    return Page(items=[alert_out(a) for a in items], total=total, page=page, page_size=page_size)


@router.get("/alerts/{alert_id}", response_model=AlertOut, tags=["alerts"])
def get_alert(alert_id: int, _: Reader, session: DbSession) -> AlertOut:
    return alert_out(get_or_404(session, Alert, alert_id, "alert"))


@router.patch("/alerts/{alert_id}", response_model=AlertOut, tags=["alerts"])
def update_alert(
    alert_id: int, body: AlertStatusUpdate, user: Triage, session: DbSession, request: Request
) -> AlertOut:
    alert = get_or_404(session, Alert, alert_id, "alert")
    previous = alert.status
    alert.status = body.status
    alert.resolved_at = utcnow() if body.status in (AlertStatus.RESOLVED, AlertStatus.FALSE_POSITIVE) else None
    audit.record(
        session,
        action="alert.status",
        actor=user,
        target_type="alert",
        target_id=alert.id,
        ip_address=client_ip(request),
        details={"from": previous.value, "to": body.status.value},
    )
    return alert_out(alert)


@router.post("/alerts/{alert_id}/suppress", response_model=SuppressionOut, status_code=201, tags=["alerts"])
def suppress_alert(
    alert_id: int, body: SuppressRequest, user: SuppressionAdmin, session: DbSession, request: Request
) -> Suppression:
    """Create a scoped suppression from an alert and mark the alert as a false positive."""
    alert = get_or_404(session, Alert, alert_id, "alert")
    value = _attribute_value(alert, body.match_key)
    if value is None:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT, f"alert evidence has no '{body.match_key}' value to suppress on"
        )
    sup = Suppression(
        rule_id=alert.rule_id,
        endpoint_id=alert.endpoint_id if body.scope == "endpoint" else None,
        match_key=body.match_key,
        match_value=value,
        reason=body.reason,
        created_by_id=user.id,
        expires_at=utcnow() + timedelta(days=body.expires_in_days) if body.expires_in_days else None,
    )
    session.add(sup)
    alert.status = AlertStatus.FALSE_POSITIVE
    alert.resolved_at = utcnow()
    session.flush()
    audit.record(
        session,
        action="suppression.create",
        actor=user,
        target_type="suppression",
        target_id=sup.id,
        ip_address=client_ip(request),
        details={
            "rule": sup.rule_id,
            "key": sup.match_key,
            "value": sup.match_value,
            "scope": body.scope,
            "reason": sup.reason,
        },
    )
    return sup


_EVIDENCE_KEYS = {
    "process_name": "name",
    "exe": "exe",
    "username": "username",
    "source_ip": "source_ip",
    "path": "path",
    "port": "port",
    "service": "service",
    "remote_address": "remote_address",
    "indicator": "indicator",
    "hostname": "hostname",
    "metric": "type",
}


def _attribute_value(alert: Alert, key: str) -> str | None:
    if key not in _EVIDENCE_KEYS:
        return None
    field = _EVIDENCE_KEYS[key]
    for item in reversed(alert.evidence):
        for candidate in (key, field):
            value: Any = item.get(candidate)
            if value not in (None, "", []):
                return str(value)
    return None


# --------------------------------------------------------------------------- rules


@router.get("/rules", tags=["rules"])
def list_rules(_: Reader, session: DbSession) -> list[dict[str, Any]]:
    configs = {c.rule_id: c for c in session.scalars(select(DetectionRuleConfig))}
    since = utcnow() - timedelta(days=7)
    counts = dict(
        session.execute(
            select(Alert.rule_id, func.count()).where(Alert.first_seen_at >= since).group_by(Alert.rule_id)
        ).all()
    )
    sup_counts = dict(session.execute(select(Suppression.rule_id, func.count()).group_by(Suppression.rule_id)).all())
    out = []
    for rule_id, cls in RULES.items():
        cfg = configs.get(rule_id)
        out.append(
            cls.describe()
            | {
                "enabled": cfg.enabled if cfg else True,
                "severity_override": cfg.severity_override.value if cfg and cfg.severity_override else None,
                "parameters": {**cls.default_params, **(cfg.parameters if cfg else {})},
                "alerts_7d": counts.get(rule_id, 0),
                "suppressions": sup_counts.get(rule_id, 0),
                "updated_at": cfg.updated_at.isoformat() if cfg else None,
            }
        )
    return out


@router.patch("/rules/{rule_id}", tags=["rules"])
def update_rule(
    rule_id: str, body: RuleUpdate, user: RuleAdmin, session: DbSession, request: Request
) -> dict[str, Any]:
    cls = RULES.get(rule_id)
    if cls is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "rule not found")
    cfg = session.get(DetectionRuleConfig, rule_id)
    if cfg is None:
        cfg = DetectionRuleConfig(rule_id=rule_id, enabled=True, parameters={})
        session.add(cfg)
    changes: dict[str, Any] = {}
    if body.enabled is not None:
        cfg.enabled = body.enabled
        changes["enabled"] = body.enabled
    if body.clear_severity_override:
        cfg.severity_override = None
        changes["severity_override"] = None
    elif body.severity_override is not None:
        cfg.severity_override = body.severity_override
        changes["severity_override"] = body.severity_override.value
    if body.parameters is not None:
        try:
            cfg.parameters = validate_params(cls, body.parameters)
        except ValueError as exc:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from exc
        changes["parameters"] = cfg.parameters
    cfg.updated_at = utcnow()
    cfg.updated_by_id = user.id
    audit.record(
        session,
        action="rule.update",
        actor=user,
        target_type="rule",
        target_id=rule_id,
        ip_address=client_ip(request),
        details=changes,
    )
    session.flush()
    return next(r for r in list_rules(user, session) if r["id"] == rule_id)


@router.get("/suppressions", response_model=list[SuppressionOut], tags=["rules"])
def list_suppressions(_: Reader, session: DbSession) -> list[Suppression]:
    return list(session.scalars(select(Suppression).order_by(Suppression.created_at.desc())))


@router.delete("/suppressions/{suppression_id}", status_code=204, tags=["rules"])
def delete_suppression(suppression_id: int, user: SuppressionAdmin, session: DbSession, request: Request) -> None:
    sup = get_or_404(session, Suppression, suppression_id, "suppression")
    audit.record(
        session,
        action="suppression.delete",
        actor=user,
        target_type="suppression",
        target_id=sup.id,
        ip_address=client_ip(request),
        details={"rule": sup.rule_id, "value": sup.match_value},
    )
    session.delete(sup)
