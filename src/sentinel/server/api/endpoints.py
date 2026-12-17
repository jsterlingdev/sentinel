"""Agent enrollment/ingestion, endpoint inventory, network and file-integrity views."""

from __future__ import annotations

from datetime import timedelta
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import ValidationError
from sqlalchemy import func, or_, select
from starlette.concurrency import run_in_threadpool

from sentinel.common.schemas import EnrollmentRequest, EnrollmentResponse, IngestResponse, TelemetryBatch
from sentinel.common.timeutil import utcnow
from sentinel.server import audit
from sentinel.server.api.common import (
    DemoFilter,
    PageNum,
    PageSize,
    apply_demo_filter,
    endpoint_status,
    get_or_404,
    like_term,
    paginate,
)
from sentinel.server.api.deps import (
    AppSettings,
    DbSession,
    client_ip,
    enforce_rate_limit,
    get_agent,
    require,
)
from sentinel.server.api.schemas import (
    ConnectionHistoryOut,
    ConnectionOut,
    EndpointOut,
    EnrollmentTokenCreate,
    EnrollmentTokenCreated,
    EnrollmentTokenOut,
    FimEventOut,
    FimFileOut,
    ListeningOut,
    MetricOut,
    Page,
    ProcessOut,
    ServiceOut,
    SoftwareOut,
)
from sentinel.server.models import (
    Alert,
    AlertStatus,
    ConnectionHistory,
    Endpoint,
    EndpointProcess,
    EndpointService,
    EndpointSoftware,
    EnrollmentToken,
    FileIntegrityEvent,
    FileIntegrityRecord,
    ListeningPortRecord,
    MetricSample,
    NetworkConnection,
    User,
)
from sentinel.server.rbac import Permission
from sentinel.server.services.ingest import EnrollmentError, create_enrollment_token, enroll_endpoint, ingest_batch

router = APIRouter()
Reader = Annotated[User, Depends(require(Permission.READ))]
EndpointAdmin = Annotated[User, Depends(require(Permission.ENDPOINT_MANAGE))]


# --------------------------------------------------------------------------- agent-facing


@router.post("/agents/enroll", response_model=EnrollmentResponse, status_code=201, tags=["agents"])
def enroll(body: EnrollmentRequest, request: Request, session: DbSession, settings: AppSettings) -> EnrollmentResponse:
    ip = client_ip(request)
    enforce_rate_limit(request, f"enroll:{ip}", 10)
    try:
        endpoint, key = enroll_endpoint(session, body)
    except EnrollmentError as exc:
        audit.record(
            session,
            action="agent.enroll",
            actor="agent",
            outcome="failure",
            ip_address=ip,
            details={"hostname": body.host.hostname},
        )
        session.commit()
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, str(exc)) from exc
    audit.record(
        session,
        action="agent.enroll",
        actor="agent",
        target_type="endpoint",
        target_id=endpoint.id,
        ip_address=ip,
        details={"hostname": endpoint.hostname},
    )
    return EnrollmentResponse(agent_id=endpoint.id, agent_key=key, heartbeat_interval_seconds=30)


@router.post("/ingest", response_model=IngestResponse, tags=["agents"])
async def ingest(request: Request, settings: AppSettings) -> IngestResponse:
    """Authenticate first (cheap), then enforce the size limit, then parse, then ingest.

    The body is read manually instead of via a Pydantic parameter so that unauthenticated or
    oversized uploads are rejected before any JSON parsing happens.
    """
    if int(request.headers.get("content-length") or 0) > settings.max_ingest_bytes:
        raise HTTPException(status.HTTP_413_CONTENT_TOO_LARGE, "telemetry batch too large")
    endpoint_id = await run_in_threadpool(_authenticate_agent, request)
    body = await request.body()
    if len(body) > settings.max_ingest_bytes:
        raise HTTPException(status.HTTP_413_CONTENT_TOO_LARGE, "telemetry batch too large")
    try:
        batch = TelemetryBatch.model_validate_json(body)
    except ValidationError as exc:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT, [{"loc": list(e["loc"]), "msg": e["msg"]} for e in exc.errors()[:20]]
        ) from exc
    return await run_in_threadpool(_ingest_sync, request, endpoint_id, batch)


def _authenticate_agent(request: Request) -> str:
    with request.app.state.db.session() as session:
        endpoint = get_agent(
            request,
            session,
            request.app.state.settings,
            request.headers.get("authorization"),
            request.headers.get("x-agent-id"),
        )
        return endpoint.id


def _ingest_sync(request: Request, endpoint_id: str, batch: TelemetryBatch) -> IngestResponse:
    with request.app.state.db.session() as session:
        endpoint = session.get(Endpoint, endpoint_id)
        if endpoint is None or endpoint.revoked:
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "not authenticated")
        result = ingest_batch(session, endpoint, batch)
        return IngestResponse(
            accepted=True,
            alerts_created=result.alerts_created,
            alerts_updated=result.alerts_updated,
            server_time=utcnow(),
        )


# --------------------------------------------------------------------------- enrollment tokens


@router.get("/enrollment-tokens", response_model=list[EnrollmentTokenOut], tags=["agents"])
def list_tokens(_: EndpointAdmin, session: DbSession) -> list[EnrollmentToken]:
    return list(session.scalars(select(EnrollmentToken).order_by(EnrollmentToken.created_at.desc()).limit(200)))


@router.post("/enrollment-tokens", response_model=EnrollmentTokenCreated, status_code=201, tags=["agents"])
def new_token(
    body: EnrollmentTokenCreate, admin: EndpointAdmin, session: DbSession, request: Request
) -> EnrollmentTokenCreated:
    token, raw = create_enrollment_token(
        session, description=body.description, hours=body.hours, created_by_id=admin.id
    )
    audit.record(
        session,
        action="enrollment_token.create",
        actor=admin,
        target_type="enrollment_token",
        target_id=token.id,
        ip_address=client_ip(request),
        details={"hours": body.hours},
    )
    return EnrollmentTokenCreated.model_validate(
        {**EnrollmentTokenOut.model_validate(token).model_dump(), "token": raw}
    )


@router.delete("/enrollment-tokens/{token_id}", status_code=204, tags=["agents"])
def revoke_token(token_id: int, admin: EndpointAdmin, session: DbSession, request: Request) -> None:
    token = get_or_404(session, EnrollmentToken, token_id, "token")
    token.revoked = True
    audit.record(
        session,
        action="enrollment_token.revoke",
        actor=admin,
        target_type="enrollment_token",
        target_id=token.id,
        ip_address=client_ip(request),
    )


# --------------------------------------------------------------------------- inventory


def _endpoint_out(ep: Endpoint, offline_after: int, open_alerts: int = 0) -> EndpointOut:
    out = EndpointOut.model_validate(ep)
    out.status = endpoint_status(ep, offline_after)
    out.open_alerts = open_alerts
    return out


@router.get("/endpoints", response_model=Page[EndpointOut], tags=["endpoints"])
def list_endpoints(
    _: Reader,
    session: DbSession,
    settings: AppSettings,
    page: PageNum = 1,
    page_size: PageSize = 50,
    q: str = "",
    demo: DemoFilter = "all",
    os_family: str = "",
) -> Page[EndpointOut]:
    stmt = select(Endpoint).order_by(Endpoint.hostname)
    stmt = apply_demo_filter(stmt, Endpoint.is_demo, demo)
    if q:
        stmt = stmt.where(Endpoint.hostname.ilike(like_term(q), escape="\\"))
    if os_family:
        stmt = stmt.where(Endpoint.os_family == os_family)
    items, total = paginate(session, stmt, page, page_size)
    counts = dict(
        session.execute(
            select(Alert.endpoint_id, func.count())
            .where(
                Alert.status.in_([AlertStatus.OPEN, AlertStatus.ACKNOWLEDGED]),
                Alert.endpoint_id.in_([e.id for e in items]),
            )
            .group_by(Alert.endpoint_id)
        ).all()
    )
    return Page(
        items=[_endpoint_out(e, settings.agent_offline_after_seconds, counts.get(e.id, 0)) for e in items],
        total=total,
        page=page,
        page_size=page_size,
    )


@router.get("/endpoints/{endpoint_id}", response_model=EndpointOut, tags=["endpoints"])
def get_endpoint(endpoint_id: str, _: Reader, session: DbSession, settings: AppSettings) -> EndpointOut:
    ep = get_or_404(session, Endpoint, endpoint_id, "endpoint")
    open_alerts = (
        session.scalar(
            select(func.count())
            .select_from(Alert)
            .where(Alert.endpoint_id == ep.id, Alert.status.in_([AlertStatus.OPEN, AlertStatus.ACKNOWLEDGED]))
        )
        or 0
    )
    return _endpoint_out(ep, settings.agent_offline_after_seconds, open_alerts)


@router.post("/endpoints/{endpoint_id}/revoke", status_code=204, tags=["endpoints"])
def revoke_endpoint(endpoint_id: str, admin: EndpointAdmin, session: DbSession, request: Request) -> None:
    ep = get_or_404(session, Endpoint, endpoint_id, "endpoint")
    ep.revoked = True
    audit.record(
        session,
        action="endpoint.revoke",
        actor=admin,
        target_type="endpoint",
        target_id=ep.id,
        ip_address=client_ip(request),
        details={"hostname": ep.hostname},
    )


@router.get("/endpoints/{endpoint_id}/metrics", response_model=list[MetricOut], tags=["endpoints"])
def endpoint_metrics(
    endpoint_id: str, _: Reader, session: DbSession, hours: Annotated[int, Query(ge=1, le=24 * 14)] = 24
) -> list[MetricSample]:
    since = utcnow() - timedelta(hours=hours)
    return list(
        session.scalars(
            select(MetricSample)
            .where(MetricSample.endpoint_id == endpoint_id, MetricSample.collected_at >= since)
            .order_by(MetricSample.collected_at)
            .limit(2000)
        )
    )


@router.get("/endpoints/{endpoint_id}/processes", response_model=list[ProcessOut], tags=["endpoints"])
def endpoint_processes(endpoint_id: str, _: Reader, session: DbSession) -> list[EndpointProcess]:
    return list(
        session.scalars(
            select(EndpointProcess)
            .where(EndpointProcess.endpoint_id == endpoint_id)
            .order_by(EndpointProcess.memory_percent.desc())
        )
    )


@router.get("/endpoints/{endpoint_id}/services", response_model=list[ServiceOut], tags=["endpoints"])
def endpoint_services(endpoint_id: str, _: Reader, session: DbSession) -> list[EndpointService]:
    return list(
        session.scalars(
            select(EndpointService).where(EndpointService.endpoint_id == endpoint_id).order_by(EndpointService.name)
        )
    )


@router.get("/endpoints/{endpoint_id}/software", response_model=list[SoftwareOut], tags=["endpoints"])
def endpoint_software(endpoint_id: str, _: Reader, session: DbSession) -> list[EndpointSoftware]:
    return list(
        session.scalars(
            select(EndpointSoftware).where(EndpointSoftware.endpoint_id == endpoint_id).order_by(EndpointSoftware.name)
        )
    )


# --------------------------------------------------------------------------- network


@router.get("/network/connections", response_model=Page[ConnectionOut], tags=["network"])
def connections(
    _: Reader,
    session: DbSession,
    page: PageNum = 1,
    page_size: PageSize = 100,
    endpoint_id: str = "",
    q: str = "",
    demo: DemoFilter = "all",
) -> Page[ConnectionOut]:
    stmt = select(NetworkConnection).join(Endpoint).order_by(NetworkConnection.remote_address)
    stmt = apply_demo_filter(stmt, Endpoint.is_demo, demo)
    if endpoint_id:
        stmt = stmt.where(NetworkConnection.endpoint_id == endpoint_id)
    if q:
        term = like_term(q)
        stmt = stmt.where(
            or_(
                NetworkConnection.remote_address.ilike(term, escape="\\"),
                NetworkConnection.process_name.ilike(term, escape="\\"),
            )
        )
    items, total = paginate(session, stmt, page, page_size)
    return Page(items=[ConnectionOut.model_validate(i) for i in items], total=total, page=page, page_size=page_size)


@router.get("/network/listening", response_model=Page[ListeningOut], tags=["network"])
def listening(
    _: Reader,
    session: DbSession,
    page: PageNum = 1,
    page_size: PageSize = 100,
    endpoint_id: str = "",
    active_only: bool = True,
    demo: DemoFilter = "all",
) -> Page[ListeningOut]:
    stmt = (
        select(ListeningPortRecord).join(Endpoint).order_by(ListeningPortRecord.in_baseline, ListeningPortRecord.port)
    )
    stmt = apply_demo_filter(stmt, Endpoint.is_demo, demo)
    if endpoint_id:
        stmt = stmt.where(ListeningPortRecord.endpoint_id == endpoint_id)
    if active_only:
        stmt = stmt.where(ListeningPortRecord.is_active.is_(True))
    items, total = paginate(session, stmt, page, page_size)
    return Page(items=[ListeningOut.model_validate(i) for i in items], total=total, page=page, page_size=page_size)


@router.post("/network/listening/{record_id}/approve", response_model=ListeningOut, tags=["network"])
def approve_listener(
    record_id: int,
    user: Annotated[User, Depends(require(Permission.ALERT_TRIAGE))],
    session: DbSession,
    request: Request,
) -> ListeningPortRecord:
    rec = get_or_404(session, ListeningPortRecord, record_id, "listening port")
    rec.in_baseline = True
    audit.record(
        session,
        action="baseline.approve_port",
        actor=user,
        target_type="listening_port",
        target_id=rec.id,
        ip_address=client_ip(request),
        details={"endpoint": rec.endpoint_id, "port": f"{rec.protocol}/{rec.port}"},
    )
    return rec


@router.get("/network/history", response_model=Page[ConnectionHistoryOut], tags=["network"])
def connection_history(
    _: Reader,
    session: DbSession,
    page: PageNum = 1,
    page_size: PageSize = 100,
    endpoint_id: str = "",
    q: str = "",
    demo: DemoFilter = "all",
) -> Page[ConnectionHistoryOut]:
    stmt = select(ConnectionHistory).join(Endpoint).order_by(ConnectionHistory.last_seen_at.desc())
    stmt = apply_demo_filter(stmt, Endpoint.is_demo, demo)
    if endpoint_id:
        stmt = stmt.where(ConnectionHistory.endpoint_id == endpoint_id)
    if q:
        term = like_term(q)
        stmt = stmt.where(
            or_(
                ConnectionHistory.remote_address.ilike(term, escape="\\"),
                ConnectionHistory.process_name.ilike(term, escape="\\"),
            )
        )
    items, total = paginate(session, stmt, page, page_size)
    return Page(
        items=[ConnectionHistoryOut.model_validate(i) for i in items], total=total, page=page, page_size=page_size
    )


# --------------------------------------------------------------------------- FIM


@router.get("/fim/files", response_model=Page[FimFileOut], tags=["fim"])
def fim_files(
    _: Reader,
    session: DbSession,
    page: PageNum = 1,
    page_size: PageSize = 100,
    endpoint_id: str = "",
    q: str = "",
    demo: DemoFilter = "all",
) -> Page[FimFileOut]:
    stmt = select(FileIntegrityRecord).join(Endpoint).order_by(FileIntegrityRecord.last_changed_at.desc())
    stmt = apply_demo_filter(stmt, Endpoint.is_demo, demo)
    if endpoint_id:
        stmt = stmt.where(FileIntegrityRecord.endpoint_id == endpoint_id)
    if q:
        stmt = stmt.where(FileIntegrityRecord.path.ilike(like_term(q), escape="\\"))
    items, total = paginate(session, stmt, page, page_size)
    return Page(items=[FimFileOut.model_validate(i) for i in items], total=total, page=page, page_size=page_size)


@router.get("/fim/events", response_model=Page[FimEventOut], tags=["fim"])
def fim_events(
    _: Reader,
    session: DbSession,
    page: PageNum = 1,
    page_size: PageSize = 100,
    endpoint_id: str = "",
    path: str = "",
    demo: DemoFilter = "all",
) -> Page[FimEventOut]:
    stmt = select(FileIntegrityEvent).order_by(FileIntegrityEvent.detected_at.desc())
    stmt = apply_demo_filter(stmt, FileIntegrityEvent.is_demo, demo)
    if endpoint_id:
        stmt = stmt.where(FileIntegrityEvent.endpoint_id == endpoint_id)
    if path:
        stmt = stmt.where(FileIntegrityEvent.path == path)
    items, total = paginate(session, stmt, page, page_size)
    return Page(items=[FimEventOut.model_validate(i) for i in items], total=total, page=page, page_size=page_size)
