"""SQL implementation of the detection ``History`` protocol."""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from sentinel.server.detection.base import EventView, MetricView
from sentinel.server.models import (
    ConnectionHistory,
    EndpointProcess,
    EndpointService,
    KnownProcess,
    ListeningPortRecord,
    MetricSample,
    SecurityEventRecord,
)


class SqlHistory:
    def __init__(self, session: Session) -> None:
        self.s = session

    def events_since(self, endpoint_id: str, event_types: set[str], since: datetime) -> list[EventView]:
        rows = self.s.execute(
            select(
                SecurityEventRecord.event_type,
                SecurityEventRecord.occurred_at,
                SecurityEventRecord.username,
                SecurityEventRecord.source_ip,
                SecurityEventRecord.message,
            )
            .where(
                SecurityEventRecord.endpoint_id == endpoint_id,
                SecurityEventRecord.event_type.in_(event_types),
                SecurityEventRecord.occurred_at >= since,
            )
            .order_by(SecurityEventRecord.occurred_at)
            .limit(5000)
        ).all()
        return [EventView(*r) for r in rows]

    def known_processes(self, endpoint_id: str) -> set[tuple[str, str]]:
        rows = self.s.execute(
            select(KnownProcess.name, KnownProcess.exe).where(KnownProcess.endpoint_id == endpoint_id)
        ).all()
        return {(r[0], r[1]) for r in rows}

    def previous_processes(self, endpoint_id: str) -> set[tuple[int, str]]:
        # Rules run before the snapshot tables are replaced, so this is the *previous* upload.
        rows = self.s.execute(
            select(EndpointProcess.pid, EndpointProcess.cmdline).where(EndpointProcess.endpoint_id == endpoint_id)
        ).all()
        return {(r[0], r[1]) for r in rows}

    def listening_baseline(self, endpoint_id: str) -> set[tuple[str, int]]:
        rows = self.s.execute(
            select(ListeningPortRecord.protocol, ListeningPortRecord.port).where(
                ListeningPortRecord.endpoint_id == endpoint_id, ListeningPortRecord.in_baseline.is_(True)
            )
        ).all()
        return {(r[0], r[1]) for r in rows}

    def previous_service_states(self, endpoint_id: str) -> dict[str, str]:
        rows = self.s.execute(
            select(EndpointService.name, EndpointService.status).where(EndpointService.endpoint_id == endpoint_id)
        ).all()
        return {r[0]: r[1] for r in rows}

    def known_peers(self, endpoint_id: str) -> set[tuple[str, int]]:
        rows = self.s.execute(
            select(ConnectionHistory.remote_address, ConnectionHistory.remote_port).where(
                ConnectionHistory.endpoint_id == endpoint_id
            )
        ).all()
        return {(r[0], r[1]) for r in rows}

    def recent_metrics(self, endpoint_id: str, limit: int) -> list[MetricView]:
        rows = self.s.execute(
            select(MetricSample.collected_at, MetricSample.cpu_percent, MetricSample.memory_percent)
            .where(MetricSample.endpoint_id == endpoint_id)
            .order_by(MetricSample.collected_at.desc())
            .limit(limit)
        ).all()
        return [MetricView(*r) for r in rows]
