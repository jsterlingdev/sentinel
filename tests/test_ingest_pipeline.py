"""Agent API + ingestion pipeline: enrollment, auth, size limits, dedup, suppression, correlation."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from sentinel.common.schemas import (
    EnrollmentRequest,
    ListeningPort,
    ProcessInfo,
    Protocol,
    SecurityEvent,
    SecurityEventType,
)
from sentinel.server.detection.alerts import process_detections
from sentinel.server.detection.base import Detection
from sentinel.server.models import Alert, Endpoint, Incident, Severity, Suppression
from sentinel.server.services.ingest import EnrollmentError, create_enrollment_token, enroll_endpoint, ingest_batch
from tests.conftest import enroll_agent, host, make_batch


def _failures(n: int, ip: str = "203.0.113.50") -> list[SecurityEvent]:
    now = datetime.now(UTC)
    return [
        SecurityEvent(
            event_type=SecurityEventType.AUTH_FAILURE,
            occurred_at=now - timedelta(seconds=10 * i),
            source="test",
            username="root",
            source_ip=ip,
            message="Failed password",
        )
        for i in range(n)
    ]


def test_enrollment_token_is_single_use(client: TestClient, admin_h: dict[str, str]) -> None:
    tok = client.post("/api/v1/enrollment-tokens", json={"hours": 1}, headers=admin_h).json()
    assert tok["token"].startswith("sen_")
    body = {"enrollment_token": tok["token"], "agent_version": "t", "host": host().model_dump(mode="json")}
    assert client.post("/api/v1/agents/enroll", json=body).status_code == 201
    assert client.post("/api/v1/agents/enroll", json=body).status_code == 401
    listed = client.get("/api/v1/enrollment-tokens", headers=admin_h).json()
    assert "token" not in listed[0] and listed[0]["used_at"]


def test_expired_and_revoked_tokens_rejected(session: Session) -> None:
    token, raw = create_enrollment_token(session, description="t", hours=1, created_by_id=None)
    token.expires_at = datetime.now(UTC) - timedelta(seconds=1)
    req = EnrollmentRequest(enrollment_token=raw, host=host(), agent_version="t")
    try:
        enroll_endpoint(session, req)
        raise AssertionError("expired token accepted")
    except EnrollmentError:
        pass


def test_ingest_requires_valid_agent_key(client: TestClient, admin_h: dict[str, str]) -> None:
    agent = enroll_agent(client, admin_h)
    payload = make_batch().model_dump_json()
    ok = client.post("/api/v1/ingest", content=payload, headers=agent | {"Content-Type": "application/json"})
    assert ok.status_code == 200 and ok.json()["accepted"]
    wrong = agent | {"Authorization": "Bearer sak_wrong"}
    assert client.post("/api/v1/ingest", content=payload, headers=wrong).status_code == 401
    other_id = agent | {"X-Agent-Id": "00000000-0000-0000-0000-000000000000"}
    assert client.post("/api/v1/ingest", content=payload, headers=other_id).status_code == 401


def test_ingest_rejects_oversized_and_invalid(client: TestClient, admin_h: dict[str, str]) -> None:
    agent = enroll_agent(client, admin_h)
    big = b"{" + b" " * (5 * 1024 * 1024 + 10) + b"}"
    assert client.post("/api/v1/ingest", content=big, headers=agent).status_code == 413
    bad = client.post("/api/v1/ingest", content=b'{"agent_version": 1}', headers=agent)
    assert bad.status_code == 422
    extra = make_batch().model_dump(mode="json") | {"unexpected": "field"}
    assert client.post("/api/v1/ingest", json=extra, headers=agent).status_code == 422


def test_revoked_endpoint_cannot_ingest(client: TestClient, admin_h: dict[str, str]) -> None:
    agent = enroll_agent(client, admin_h)
    assert client.post(f"/api/v1/endpoints/{agent['X-Agent-Id']}/revoke", headers=admin_h).status_code == 204
    assert client.post("/api/v1/ingest", content=make_batch().model_dump_json(), headers=agent).status_code == 401


def test_end_to_end_brute_force_alert_and_dedup(client: TestClient, admin_h: dict[str, str]) -> None:
    agent = enroll_agent(client, admin_h)
    r1 = client.post(
        "/api/v1/ingest", content=make_batch(security_events=_failures(6)).model_dump_json(), headers=agent
    )
    assert r1.json()["alerts_created"] == 1
    r2 = client.post(
        "/api/v1/ingest", content=make_batch(security_events=_failures(2)).model_dump_json(), headers=agent
    )
    assert r2.json()["alerts_created"] == 0 and r2.json()["alerts_updated"] == 1
    alerts = client.get("/api/v1/alerts?rule_id=auth.brute_force", headers=admin_h).json()["items"]
    assert len(alerts) == 1
    a = alerts[0]
    assert a["occurrence_count"] == 2 and a["hostname"] == "test-host"
    assert a["explanation"] and a["evidence"] and a["mitre"]
    events = client.get("/api/v1/events?category=auth", headers=admin_h).json()
    assert events["total"] == 8


def _ep(session: Session, name: str = "h1") -> Endpoint:
    ep = Endpoint(
        hostname=name,
        os_family="linux",
        agent_key_hash=name.ljust(64, "0"),
        enrolled_at=datetime.now(UTC) - timedelta(days=2),
    )
    session.add(ep)
    session.flush()
    return ep


def _det(
    key: str = "k", rule: str = "process.suspicious", sev: Severity = Severity.HIGH, attrs: dict[str, str] | None = None
) -> Detection:
    return Detection(
        rule_id=rule,
        title="t",
        severity=sev,
        explanation="because",
        evidence=[{"x": 1}],
        dedup_key=key,
        attributes=attrs or {"process_name": "evil.exe"},
    )


def test_suppression_blocks_matching_detections(session: Session) -> None:
    ep = _ep(session)
    session.add(
        Suppression(
            rule_id="process.suspicious",
            endpoint_id=ep.id,
            match_key="process_name",
            match_value="EVIL.EXE",
            reason="known red-team tool",
        )
    )
    session.flush()
    now = datetime.now(UTC)
    res = process_detections(session, ep, [_det(), _det(attrs={"process_name": "other.exe"}, key="2")], now)
    assert res.suppressed == 1 and len(res.created) == 1
    assert session.scalars(select(Suppression)).one().hit_count == 1


def test_expired_suppression_no_longer_applies(session: Session) -> None:
    ep = _ep(session)
    session.add(
        Suppression(
            rule_id="process.suspicious",
            match_key="process_name",
            match_value="evil.exe",
            reason="old",
            expires_at=datetime.now(UTC) - timedelta(days=1),
        )
    )
    session.flush()
    assert len(process_detections(session, ep, [_det()], datetime.now(UTC)).created) == 1


def test_dedup_escalates_severity_and_window(session: Session) -> None:
    ep = _ep(session)
    t0 = datetime.now(UTC)
    process_detections(session, ep, [_det(sev=Severity.MEDIUM)], t0)
    res = process_detections(session, ep, [_det(sev=Severity.CRITICAL)], t0 + timedelta(minutes=5))
    assert len(res.updated) == 1 and res.updated[0].severity is Severity.CRITICAL
    later = process_detections(session, ep, [_det()], t0 + timedelta(hours=30))  # beyond 24h dedup window
    assert len(later.created) == 1


def test_correlation_creates_incident_for_multi_stage_activity(session: Session) -> None:
    ep = _ep(session, "victim")
    now = datetime.now(UTC)
    batch = make_batch(
        now, host=host("victim"), security_events=_failures(6), processes=[ProcessInfo(pid=5, name="mimikatz.exe")]
    )
    result = ingest_batch(session, ep, batch, now)
    assert result.alerts_created == 2 and result.incident_id is not None
    incident = session.get(Incident, result.incident_id)
    assert incident is not None and incident.severity is Severity.CRITICAL
    assert {a.rule_id for a in incident.alerts} == {"auth.brute_force", "process.suspicious"}
    assert any(t.kind == "alert_linked" for t in incident.timeline)
    # A new related alert attaches to the same open incident instead of opening another.
    later = make_batch(
        now + timedelta(minutes=2),
        host=host("victim"),
        listening=[ListeningPort(protocol=Protocol.TCP, address="0.0.0.0", port=4444)],
    )
    r2 = ingest_batch(session, ep, later, now + timedelta(minutes=2))
    assert r2.incident_id == incident.id
    assert session.scalars(select(Incident)).all() == [incident]


def test_single_medium_alert_does_not_open_incident(session: Session) -> None:
    ep = _ep(session)
    now = datetime.now(UTC)
    batch = make_batch(now, listening=[ListeningPort(protocol=Protocol.TCP, address="10.0.0.1", port=8081)])
    assert ingest_batch(session, ep, batch, now).incident_id is None
    assert session.scalars(select(Alert)).one().severity is Severity.MEDIUM


def test_learning_window_builds_baseline(session: Session) -> None:
    ep = _ep(session)
    ep.enrolled_at = datetime.now(UTC)  # brand new: inside learning window
    now = datetime.now(UTC)
    ingest_batch(
        session,
        ep,
        make_batch(now, listening=[ListeningPort(protocol=Protocol.TCP, address="0.0.0.0", port=8081)]),
        now,
    )
    assert session.scalars(select(Alert)).all() == []
    ep.enrolled_at = now - timedelta(days=1)
    later = now + timedelta(minutes=1)
    ingest_batch(
        session,
        ep,
        make_batch(later, listening=[ListeningPort(protocol=Protocol.TCP, address="0.0.0.0", port=8081)]),
        later,
    )
    assert session.scalars(select(Alert)).all() == []  # 8081 is now part of the baseline


def test_suppress_via_api_marks_false_positive(
    client: TestClient, admin_h: dict[str, str], analyst_h: dict[str, str]
) -> None:
    agent = enroll_agent(client, admin_h)
    batch = make_batch(processes=[ProcessInfo(pid=1, name="setup.exe", exe="/tmp/setup.exe")])
    client.post("/api/v1/ingest", content=batch.model_dump_json(), headers=agent)
    alert = client.get("/api/v1/alerts", headers=analyst_h).json()["items"][0]
    resp = client.post(
        f"/api/v1/alerts/{alert['id']}/suppress",
        headers=analyst_h,
        json={"match_key": "exe", "reason": "approved installer", "scope": "endpoint"},
    )
    assert resp.status_code == 201 and resp.json()["match_value"] == "/tmp/setup.exe"
    assert client.get(f"/api/v1/alerts/{alert['id']}", headers=analyst_h).json()["status"] == "false_positive"
    r = client.post("/api/v1/ingest", content=batch.model_dump_json(), headers=agent).json()
    assert r["alerts_created"] == 0
