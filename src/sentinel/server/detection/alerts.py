"""Turns detections into alerts: suppression, deduplication, persistence, broadcast."""

from __future__ import annotations

import hashlib
import logging
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from sentinel.server.detection.base import Detection
from sentinel.server.models import Alert, AlertStatus, Endpoint, Suppression
from sentinel.server.realtime import queue_broadcast
from sentinel.server.services import settings as runtime_settings

log = logging.getLogger(__name__)

MAX_EVIDENCE_ITEMS = 50


def fingerprint(rule_id: str, endpoint_id: str | None, dedup_key: str) -> str:
    return hashlib.sha256(f"{rule_id}|{endpoint_id or '-'}|{dedup_key}".encode()).hexdigest()


@dataclass
class ProcessResult:
    created: list[Alert] = field(default_factory=list)
    updated: list[Alert] = field(default_factory=list)
    suppressed: int = 0


def _active_suppressions(session: Session, endpoint_id: str | None, now: datetime) -> list[Suppression]:
    return list(
        session.scalars(
            select(Suppression).where(
                or_(Suppression.endpoint_id.is_(None), Suppression.endpoint_id == endpoint_id),
                or_(Suppression.expires_at.is_(None), Suppression.expires_at > now),
            )
        )
    )


def _matches(sup: Suppression, det: Detection) -> bool:
    if sup.rule_id not in (det.rule_id, "*"):
        return False
    value = det.attributes.get(sup.match_key)
    return value is not None and value.lower() == sup.match_value.lower()


def alert_to_dict(alert: Alert) -> dict[str, object]:
    return {
        "id": alert.id,
        "rule_id": alert.rule_id,
        "title": alert.title,
        "severity": alert.severity.value,
        "status": alert.status.value,
        "endpoint_id": alert.endpoint_id,
        "hostname": alert.endpoint.hostname if alert.endpoint else None,
        "occurrence_count": alert.occurrence_count,
        "last_seen_at": alert.last_seen_at.isoformat(),
        "is_demo": alert.is_demo,
    }


def process_detections(
    session: Session, endpoint: Endpoint | None, detections: list[Detection], now: datetime
) -> ProcessResult:
    result = ProcessResult()
    if not detections:
        return result
    endpoint_id = endpoint.id if endpoint else None
    suppressions = _active_suppressions(session, endpoint_id, now)
    dedup_window = timedelta(hours=runtime_settings.get(session, "alert_dedup_hours"))

    for det in detections:
        sup = next((s for s in suppressions if _matches(s, det)), None)
        if sup is not None:
            sup.hit_count += 1
            result.suppressed += 1
            continue

        fp = fingerprint(det.rule_id, endpoint_id, det.dedup_key)
        existing = session.scalars(
            select(Alert)
            .where(
                Alert.fingerprint == fp,
                Alert.status.in_([AlertStatus.OPEN, AlertStatus.ACKNOWLEDGED]),
                Alert.last_seen_at >= now - dedup_window,
            )
            .order_by(Alert.last_seen_at.desc())
            .limit(1)
        ).first()

        if existing is not None:
            existing.occurrence_count += 1
            existing.last_seen_at = now
            if det.severity.rank > existing.severity.rank:
                existing.severity = det.severity
                existing.title = det.title
                existing.explanation = det.explanation
            existing.evidence = (list(existing.evidence) + det.evidence)[-MAX_EVIDENCE_ITEMS:]
            result.updated.append(existing)
            continue

        alert = Alert(
            rule_id=det.rule_id,
            title=det.title[:300],
            severity=det.severity,
            endpoint_id=endpoint_id,
            fingerprint=fp,
            explanation=det.explanation,
            evidence=det.evidence[:MAX_EVIDENCE_ITEMS],
            mitre=[t.as_dict() for t in det.mitre],
            first_seen_at=now,
            last_seen_at=now,
            is_demo=bool(endpoint and endpoint.is_demo),
        )
        alert.endpoint = endpoint
        session.add(alert)
        result.created.append(alert)

    session.flush()
    for alert in result.created:
        queue_broadcast(session, "alert.created", alert_to_dict(alert))
    for alert in result.updated:
        queue_broadcast(session, "alert.updated", alert_to_dict(alert))
    return result
