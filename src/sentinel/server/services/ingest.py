"""Agent enrollment and telemetry ingestion pipeline.

Order of operations in :func:`ingest_batch` matters and is deliberate:

1. Persist *events* (security events, FIM changes) first, so windowed rules such as brute
   force see this batch's events together with history.
2. Run detection while the *snapshot/baseline* tables still hold the previous state, so
   "what changed since last time" rules (services, listeners, peers, CPU history) compare
   against the right baseline.
3. Update snapshots and baselines.
4. Deduplicate/suppress detections into alerts, then correlate alerts into incidents.

Everything happens in one transaction: either the whole batch is accepted or none of it.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy import delete, select, update
from sqlalchemy.orm import Session

from sentinel.common.schemas import (
    EnrollmentRequest,
    FimChangeType,
    SecurityEventType,
    TelemetryBatch,
)
from sentinel.common.timeutil import utcnow
from sentinel.server.detection.alerts import process_detections
from sentinel.server.detection.base import DetectionContext, EndpointRef
from sentinel.server.detection.engine import instantiate_rules, run_rules
from sentinel.server.detection.history import SqlHistory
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
    KnownProcess,
    ListeningPortRecord,
    MetricSample,
    NetworkConnection,
    SecurityEventRecord,
    Severity,
)
from sentinel.server.realtime import queue_broadcast
from sentinel.server.security import digest_secret, generate_secret
from sentinel.server.services import settings as runtime_settings
from sentinel.server.services.incidents import correlate_endpoint

log = logging.getLogger(__name__)

EVENT_CATEGORY: dict[SecurityEventType, tuple[str, Severity]] = {
    SecurityEventType.AUTH_FAILURE: ("auth", Severity.LOW),
    SecurityEventType.AUTH_SUCCESS: ("auth", Severity.INFO),
    SecurityEventType.ACCOUNT_CREATED: ("account", Severity.MEDIUM),
    SecurityEventType.ACCOUNT_DELETED: ("account", Severity.LOW),
    SecurityEventType.ADMIN_GROUP_CHANGE: ("account", Severity.MEDIUM),
    SecurityEventType.PRIVILEGE_ESCALATION: ("account", Severity.INFO),
    SecurityEventType.SERVICE_STOPPED: ("system", Severity.LOW),
    SecurityEventType.AUDIT_LOG_CLEARED: ("system", Severity.HIGH),
    SecurityEventType.OTHER: ("system", Severity.INFO),
}


class EnrollmentError(ValueError):
    pass


# --------------------------------------------------------------------------- enrollment


def create_enrollment_token(
    session: Session, *, description: str, hours: int, created_by_id: int | None
) -> tuple[EnrollmentToken, str]:
    raw = "sen_" + generate_secret(32)
    token = EnrollmentToken(
        token_hash=digest_secret(raw),
        token_prefix=raw[:12],
        description=description,
        created_by_id=created_by_id,
        expires_at=utcnow() + timedelta(hours=hours),
    )
    session.add(token)
    session.flush()
    return token, raw


def enroll_endpoint(session: Session, request: EnrollmentRequest, *, is_demo: bool = False) -> tuple[Endpoint, str]:
    """Exchange a one-time enrollment token for a per-endpoint agent key.

    The token is single use and time limited. The returned agent key is shown once; only
    its SHA-256 digest is stored.
    """
    now = utcnow()
    token = session.scalars(
        select(EnrollmentToken)
        .where(EnrollmentToken.token_hash == digest_secret(request.enrollment_token))
        .with_for_update()
    ).first()
    if token is None or token.revoked or token.used_at is not None or token.expires_at <= now:
        raise EnrollmentError("invalid, expired or already used enrollment token")
    agent_key = "sak_" + generate_secret(32)
    endpoint = Endpoint(agent_key_hash=digest_secret(agent_key), is_demo=is_demo, enrolled_at=now)
    _apply_host(endpoint, request.host, request.agent_version)
    session.add(endpoint)
    session.flush()
    token.used_at = now
    token.endpoint_id = endpoint.id
    _platform_event(session, endpoint, "agent_enrolled", f"Agent enrolled on {endpoint.hostname}", now)
    queue_broadcast(session, "endpoint.enrolled", {"id": endpoint.id, "hostname": endpoint.hostname})
    return endpoint, agent_key


def authenticate_agent(session: Session, agent_id: str, agent_key: str) -> Endpoint | None:
    endpoint = session.get(Endpoint, agent_id)
    if endpoint is None or endpoint.revoked:
        # Compute a digest anyway so response timing does not reveal whether the id exists.
        digest_secret(agent_key)
        return None
    from sentinel.server.security import secrets_match

    return endpoint if secrets_match(agent_key, endpoint.agent_key_hash) else None


# --------------------------------------------------------------------------- ingestion


@dataclass
class IngestResult:
    alerts_created: int
    alerts_updated: int
    suppressed: int
    incident_id: int | None


def _apply_host(endpoint: Endpoint, host: object, agent_version: str) -> None:
    from sentinel.common.schemas import HostInfo

    assert isinstance(host, HostInfo)
    endpoint.hostname = host.hostname
    endpoint.os_family = host.os_family
    endpoint.os_name = host.os_name
    endpoint.os_version = host.os_version
    endpoint.kernel = host.kernel
    endpoint.architecture = host.architecture
    endpoint.ip_addresses = list(host.ip_addresses)
    endpoint.boot_time = host.boot_time
    endpoint.agent_version = agent_version


def _platform_event(
    session: Session,
    endpoint: Endpoint,
    event_type: str,
    message: str,
    now: datetime,
    severity: Severity = Severity.INFO,
) -> None:
    session.add(
        SecurityEventRecord(
            endpoint_id=endpoint.id,
            category="agent",
            event_type=event_type,
            severity=severity,
            occurred_at=now,
            received_at=now,
            source="sentinel",
            message=message,
            is_demo=endpoint.is_demo,
        )
    )


def _store_events(session: Session, endpoint: Endpoint, batch: TelemetryBatch, now: datetime) -> None:
    for ev in batch.security_events:
        category, severity = EVENT_CATEGORY[ev.event_type]
        session.add(
            SecurityEventRecord(
                endpoint_id=endpoint.id,
                category=category,
                event_type=ev.event_type.value,
                severity=severity,
                occurred_at=ev.occurred_at,
                received_at=now,
                source=ev.source,
                username=ev.username,
                source_ip=ev.source_ip,
                message=ev.message,
                data=dict(ev.raw),
                is_demo=endpoint.is_demo,
            )
        )
    if batch.fim_summary is not None:
        endpoint.fim_summary = batch.fim_summary.model_dump(mode="json")
    for ch in batch.fim_changes:
        session.add(
            FileIntegrityEvent(
                endpoint_id=endpoint.id,
                path=ch.path,
                change_type=ch.change_type.value,
                old_sha256=ch.old_sha256,
                new_sha256=ch.new_sha256,
                size_bytes=ch.size_bytes,
                detected_at=ch.detected_at,
                is_demo=endpoint.is_demo,
            )
        )
        record = session.scalars(
            select(FileIntegrityRecord).where(
                FileIntegrityRecord.endpoint_id == endpoint.id, FileIntegrityRecord.path == ch.path
            )
        ).first()
        if record is None:
            record = FileIntegrityRecord(endpoint_id=endpoint.id, path=ch.path, change_count=0)
            session.add(record)
        record.sha256 = ch.new_sha256
        record.size_bytes = ch.size_bytes
        record.status = "deleted" if ch.change_type is FimChangeType.DELETED else "present"
        record.last_change = ch.change_type.value
        record.last_changed_at = ch.detected_at
        record.change_count = (record.change_count or 0) + 1
        session.add(
            SecurityEventRecord(
                endpoint_id=endpoint.id,
                category="fim",
                event_type=f"file_{ch.change_type.value}",
                severity=Severity.MEDIUM,
                occurred_at=ch.detected_at,
                received_at=now,
                source="sentinel:fim",
                message=f"{ch.path} {ch.change_type.value}",
                data={"path": ch.path, "old_sha256": ch.old_sha256, "new_sha256": ch.new_sha256},
                is_demo=endpoint.is_demo,
            )
        )


def _update_snapshots(
    session: Session, endpoint: Endpoint, batch: TelemetryBatch, now: datetime, learning: bool
) -> None:
    eid = endpoint.id
    if (m := batch.metrics) is not None:
        disk_max = max((d.percent for d in m.disks), default=0.0)
        session.add(
            MetricSample(
                endpoint_id=eid,
                collected_at=batch.collected_at,
                cpu_percent=m.cpu_percent,
                memory_percent=m.memory_percent,
                swap_percent=m.swap_percent,
                disk_max_percent=disk_max,
                process_count=m.process_count,
                uptime_seconds=m.uptime_seconds,
            )
        )
        endpoint.latest_metrics = m.model_dump(mode="json") | {"collected_at": batch.collected_at.isoformat()}

    if batch.processes is not None:
        session.execute(delete(EndpointProcess).where(EndpointProcess.endpoint_id == eid))
        session.add_all(
            EndpointProcess(
                endpoint_id=eid,
                pid=p.pid,
                ppid=p.ppid,
                name=p.name,
                exe=p.exe,
                cmdline=p.cmdline,
                username=p.username,
                memory_percent=p.memory_percent,
                create_time=p.create_time,
            )
            for p in batch.processes
        )
        known = SqlHistory(session).known_processes(eid)
        new = {(p.name, p.exe) for p in batch.processes} - known
        session.add_all(
            KnownProcess(endpoint_id=eid, name=n, exe=e, first_seen_at=now, last_seen_at=now) for n, e in new
        )

    if batch.services is not None:
        existing = {
            s.name: s for s in session.scalars(select(EndpointService).where(EndpointService.endpoint_id == eid))
        }
        for svc in batch.services:
            row = existing.pop(svc.name, None)
            if row is None:
                session.add(
                    EndpointService(
                        endpoint_id=eid,
                        name=svc.name,
                        display_name=svc.display_name,
                        status=svc.status,
                        start_type=svc.start_type,
                        updated_at=now,
                    )
                )
            else:
                row.status, row.display_name, row.start_type, row.updated_at = (
                    svc.status,
                    svc.display_name,
                    svc.start_type,
                    now,
                )
        for gone in existing.values():
            session.delete(gone)

    if batch.software is not None:
        session.execute(delete(EndpointSoftware).where(EndpointSoftware.endpoint_id == eid))
        session.add_all(
            EndpointSoftware(endpoint_id=eid, name=s.name, version=s.version, publisher=s.publisher)
            for s in batch.software
        )

    if batch.listening is not None:
        port_rows = {
            (r.protocol, r.address, r.port): r
            for r in session.scalars(select(ListeningPortRecord).where(ListeningPortRecord.endpoint_id == eid))
        }
        session.execute(
            update(ListeningPortRecord).where(ListeningPortRecord.endpoint_id == eid).values(is_active=False)
        )
        for lp in batch.listening:
            port_key = (lp.protocol.value, lp.address, lp.port)
            port_row = port_rows.get(port_key)
            if port_row is None:
                port_row = ListeningPortRecord(
                    endpoint_id=eid,
                    protocol=lp.protocol.value,
                    address=lp.address,
                    port=lp.port,
                    first_seen_at=now,
                    in_baseline=learning,
                )
                session.add(port_row)
                port_rows[port_key] = port_row
            port_row.is_active = True
            port_row.last_seen_at = now
            port_row.process_name = lp.process_name
            port_row.pid = lp.pid

    if batch.connections is not None:
        session.execute(delete(NetworkConnection).where(NetworkConnection.endpoint_id == eid))
        session.add_all(
            NetworkConnection(
                endpoint_id=eid,
                protocol=c.protocol.value,
                local_address=c.local_address,
                local_port=c.local_port,
                remote_address=c.remote_address,
                remote_port=c.remote_port,
                status=c.status,
                pid=c.pid,
                process_name=c.process_name,
                observed_at=now,
            )
            for c in batch.connections
        )
        history = {
            (h.protocol, h.remote_address, h.remote_port, h.process_name): h
            for h in session.scalars(select(ConnectionHistory).where(ConnectionHistory.endpoint_id == eid))
        }
        seen: set[tuple[str, str, int, str]] = set()
        for c in batch.connections:
            if not c.remote_address:
                continue
            conn_key = (c.protocol.value, c.remote_address, c.remote_port, c.process_name)
            if conn_key in seen:
                continue
            seen.add(conn_key)
            hist = history.get(conn_key)
            if hist is None:
                session.add(
                    ConnectionHistory(
                        endpoint_id=eid,
                        protocol=conn_key[0],
                        remote_address=conn_key[1],
                        remote_port=conn_key[2],
                        process_name=conn_key[3],
                        first_seen_at=now,
                        last_seen_at=now,
                    )
                )
            else:
                hist.last_seen_at = now
                hist.times_seen += 1


def _mark_back_online(session: Session, endpoint: Endpoint, now: datetime) -> None:
    if not endpoint.offline_alerted:
        return
    endpoint.offline_alerted = False
    _platform_event(session, endpoint, "endpoint_online", f"{endpoint.hostname} resumed reporting", now)
    for alert in session.scalars(
        select(Alert).where(
            Alert.endpoint_id == endpoint.id,
            Alert.rule_id == "availability.endpoint_offline",
            Alert.status.in_([AlertStatus.OPEN, AlertStatus.ACKNOWLEDGED]),
        )
    ):
        alert.status = AlertStatus.RESOLVED
        alert.resolved_at = now
        alert.evidence = [
            *alert.evidence,
            {"type": "recovery", "at": now.isoformat(), "detail": "endpoint resumed reporting"},
        ]


def ingest_batch(
    session: Session, endpoint: Endpoint, batch: TelemetryBatch, now: datetime | None = None
) -> IngestResult:
    now = now or utcnow()
    _apply_host(endpoint, batch.host, batch.agent_version)
    endpoint.last_seen_at = now
    endpoint.collector_errors = list(batch.collector_errors)
    _mark_back_online(session, endpoint, now)

    _store_events(session, endpoint, batch, now)
    session.flush()

    learning_minutes = runtime_settings.get(session, "baseline_learning_minutes")
    learning = now - endpoint.enrolled_at < timedelta(minutes=learning_minutes)
    ctx = DetectionContext(
        endpoint=EndpointRef(
            endpoint.id, endpoint.hostname, endpoint.os_family, endpoint.enrolled_at, endpoint.is_demo
        ),
        batch=batch,
        now=now,
        history=SqlHistory(session),
        learning=learning,
    )
    detections = run_rules(instantiate_rules(session), ctx)

    _update_snapshots(session, endpoint, batch, now, learning)
    result = process_detections(session, endpoint, detections, now)
    incident = correlate_endpoint(session, endpoint, now)

    queue_broadcast(
        session,
        "endpoint.heartbeat",
        {
            "id": endpoint.id,
            "hostname": endpoint.hostname,
            "last_seen_at": now.isoformat(),
            "cpu": batch.metrics.cpu_percent if batch.metrics else None,
            "is_demo": endpoint.is_demo,
        },
    )
    if batch.security_events or batch.fim_changes:
        queue_broadcast(
            session,
            "events.ingested",
            {
                "endpoint_id": endpoint.id,
                "hostname": endpoint.hostname,
                "security_events": len(batch.security_events),
                "fim_changes": len(batch.fim_changes),
                "is_demo": endpoint.is_demo,
            },
        )
    return IngestResult(len(result.created), len(result.updated), result.suppressed, incident.id if incident else None)
