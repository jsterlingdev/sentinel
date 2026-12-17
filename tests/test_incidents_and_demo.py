from __future__ import annotations

from collections import Counter
from datetime import UTC, datetime

from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from sentinel.server.config import Settings
from sentinel.server.demo.lab import seed_demo
from sentinel.server.models import Alert, Endpoint, Incident, Report
from sentinel.server.services.incidents import evidence_digest


def _create(client: TestClient, h: dict[str, str], **kw: object) -> dict:  # type: ignore[type-arg]
    body = {"title": "Suspicious login", "severity": "high", "description": "d"} | kw
    resp = client.post("/api/v1/incidents", json=body, headers=h)
    assert resp.status_code == 201, resp.text
    return resp.json()  # type: ignore[no-any-return]


def test_incident_lifecycle(client: TestClient, analyst_h: dict[str, str]) -> None:
    inc = _create(client, analyst_h)
    iid = inc["id"]
    users = client.get("/api/v1/users", headers=analyst_h).json()
    analyst_id = next(u["id"] for u in users if u["username"] == "analyst")
    assert (
        client.post(f"/api/v1/incidents/{iid}/assign", json={"assignee_id": analyst_id}, headers=analyst_h).json()[
            "assignee_name"
        ]
        == "analyst"
    )
    note = client.post(f"/api/v1/incidents/{iid}/notes", json={"body": "Checked VPN logs"}, headers=analyst_h)
    assert note.status_code == 201 and note.json()["author_name"] == "analyst"
    ev = client.post(
        f"/api/v1/incidents/{iid}/evidence",
        headers=analyst_h,
        json={"kind": "log", "title": "auth.log excerpt", "content": "Failed password ...", "data": {"n": 3}},
    )
    assert ev.json()["sha256"] == evidence_digest("Failed password ...", {"n": 3})

    # Invalid transition and missing resolution summary are rejected.
    assert (
        client.post(f"/api/v1/incidents/{iid}/status", json={"status": "contained"}, headers=analyst_h).status_code
        == 409
    )
    for step in ("investigating", "contained"):
        assert (
            client.post(f"/api/v1/incidents/{iid}/status", json={"status": step}, headers=analyst_h).status_code == 200
        )
    assert (
        client.post(f"/api/v1/incidents/{iid}/status", json={"status": "resolved"}, headers=analyst_h).status_code
        == 409
    )
    resolved = client.post(
        f"/api/v1/incidents/{iid}/status",
        headers=analyst_h,
        json={"status": "resolved", "resolution_summary": "Password reset", "root_cause": "Reuse"},
    )
    assert resolved.json()["resolved_at"]
    closed = client.post(f"/api/v1/incidents/{iid}/status", json={"status": "closed"}, headers=analyst_h).json()
    assert closed["status"] == "closed"
    kinds = [t["kind"] for t in closed["timeline"]]
    assert kinds[0] == "created" and kinds.count("status") == 4 and "note" in kinds and "evidence" in kinds

    report = client.get(f"/api/v1/incidents/{iid}/report", headers=analyst_h)
    assert report.headers["content-type"].startswith("text/markdown")
    assert "## Resolution" in report.text and "Password reset" in report.text and "auth.log excerpt" in report.text


def test_incident_search_filter_paginate(
    client: TestClient, analyst_h: dict[str, str], viewer_h: dict[str, str]
) -> None:
    for i in range(7):
        _create(
            client, analyst_h, title=f"Case {i} {'ransom' if i % 2 else 'phish'}", severity="low" if i < 3 else "high"
        )
    page = client.get("/api/v1/incidents?page_size=3&page=2", headers=viewer_h).json()
    assert page["total"] == 7 and len(page["items"]) == 3
    assert client.get("/api/v1/incidents?q=ransom", headers=viewer_h).json()["total"] == 3
    assert client.get("/api/v1/incidents?severity=low", headers=viewer_h).json()["total"] == 3
    assert client.get("/api/v1/incidents?status=open", headers=viewer_h).json()["total"] == 7
    assert (
        client.post("/api/v1/incidents", json={"title": "x" * 3, "severity": "low"}, headers=viewer_h).status_code
        == 403
    )
    # LIKE wildcards in user input are escaped, not interpreted.
    assert client.get("/api/v1/incidents?q=%25", headers=viewer_h).json()["total"] == 0


def _snapshot(session: Session) -> Counter[tuple[str, str]]:
    return Counter((a.rule_id, a.title) for a in session.scalars(select(Alert)))


def test_demo_lab_is_deterministic_labelled_and_covers_scenarios(session: Session, settings: Settings) -> None:
    ref = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)
    result = seed_demo(session, settings, seed=7, now=ref)
    first = _snapshot(session)
    seed_demo(session, settings, seed=7, now=ref)  # idempotent re-seed
    assert _snapshot(session) == first

    assert result["endpoints"] == 4
    assert all(e.is_demo and e.hostname.startswith("demo-") for e in session.scalars(select(Endpoint)))
    assert all(a.is_demo for a in session.scalars(select(Alert)))
    rules = {rule for rule, _ in first}
    for expected in (
        "auth.brute_force",
        "account.admin_change",
        "fim.change",
        "process.suspicious",
        "network.unexpected_listener",
        "network.suspicious_connection",
        "defense.security_service_stopped",
        "resource.anomaly",
        "availability.endpoint_offline",
    ):
        assert expected in rules, expected
    brute = [t for r, t in first if r == "auth.brute_force"]
    assert any("Successful logon after brute force" in t for t in brute)
    # Three failed logons on demo-app-02 are below threshold and must not alert.
    assert not any("192.0.2.80" in t for t in brute)
    incidents = session.scalars(select(Incident)).all()
    assert all(i.is_demo for i in incidents)
    assert any(i.escalated for i in incidents)
    assert any(i.status.value == "closed" for i in incidents)
    assert session.scalars(select(Report).where(Report.kind == "daily_summary")).first().includes_demo_data  # type: ignore[union-attr]


def test_demo_api_and_overview_separation(
    client: TestClient, admin_h: dict[str, str], viewer_h: dict[str, str]
) -> None:
    assert client.post("/api/v1/demo/seed", headers=viewer_h).status_code == 403
    assert client.post("/api/v1/demo/seed", headers=admin_h).status_code == 200
    all_ = client.get("/api/v1/overview", headers=viewer_h).json()
    real = client.get("/api/v1/overview?demo=real", headers=viewer_h).json()
    assert all_["demo_data_present"] and all_["endpoints"]["total"] == 4
    assert real["endpoints"]["total"] == 0 and sum(real["active_alerts"].values()) == 0
    assert sum(all_["active_alerts"].values()) > 0 and all_["mitre_7d"]
    endpoints = client.get("/api/v1/endpoints?demo=demo", headers=viewer_h).json()["items"]
    status = {e["hostname"]: e["status"] for e in endpoints}
    assert status["demo-db-01"] == "offline"
    reset = client.delete("/api/v1/demo", headers=admin_h).json()
    assert reset["endpoints"] == 4
    assert client.get("/api/v1/alerts", headers=viewer_h).json()["total"] == 0


def test_demo_only_outage_host_is_offline_and_heartbeat_keeps_hosts_online(
    session: Session, settings: Settings
) -> None:
    from datetime import timedelta

    from sentinel.server.api.common import endpoint_status
    from sentinel.server.automation.engine import get_config
    from sentinel.server.demo.lab import demo_heartbeat, reset_demo_data

    ref = datetime.now(UTC).replace(microsecond=0)
    seed_demo(session, settings, now=ref)
    status = {
        e.hostname: endpoint_status(e, settings.agent_offline_after_seconds) for e in session.scalars(select(Endpoint))
    }
    assert status == {"demo-web-01": "online", "demo-ws-07": "online", "demo-app-02": "online", "demo-db-01": "offline"}
    offline_alerts = session.scalars(select(Alert).where(Alert.rule_id == "availability.endpoint_offline")).all()
    assert [a.title for a in offline_alerts] == ["Endpoint offline: demo-db-01"]
    assert get_config(session, "demo_heartbeat").enabled

    assert demo_heartbeat(session, ref + timedelta(minutes=10)) == ["demo-app-02", "demo-web-01", "demo-ws-07"]
    reset_demo_data(session)
    assert not get_config(session, "demo_heartbeat").enabled
