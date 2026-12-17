from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from sentinel.server.automation.engine import AutomationError, approve_run, execute_run, request_run, run_due_workflows
from sentinel.server.automation.notifications import RetryableError, sign_payload
from sentinel.server.config import Settings
from sentinel.server.db import Database
from sentinel.server.models import (
    Alert,
    AutomationRun,
    Endpoint,
    Incident,
    MetricSample,
    Report,
    Role,
    RunStatus,
    Severity,
    User,
)
from sentinel.server.services import incidents as svc


def _user(session: Session, name: str, role: Role = Role.ADMIN) -> User:
    return session.scalars(select(User).where(User.username == name)).one()


def _ep(session: Session, last_seen: datetime | None) -> Endpoint:
    ep = Endpoint(
        hostname="h",
        os_family="linux",
        agent_key_hash="1" * 64,
        last_seen_at=last_seen,
        enrolled_at=datetime.now(UTC) - timedelta(days=30),
    )
    session.add(ep)
    session.flush()
    return ep


def test_health_check_raises_offline_alert_once(session: Session, settings: Settings) -> None:
    ep = _ep(session, datetime.now(UTC) - timedelta(hours=1))
    for _ in range(2):
        run = request_run(
            session, "endpoint_health_check", params=None, trigger="manual", dry_run=False, requested_by=None
        )
        execute_run(session, run, settings)
        assert run.status is RunStatus.SUCCEEDED
    alerts = session.scalars(select(Alert).where(Alert.rule_id == "availability.endpoint_offline")).all()
    assert len(alerts) == 1 and ep.offline_alerted
    assert "has not sent telemetry" in alerts[0].explanation


def test_dry_run_changes_nothing(session: Session, settings: Settings) -> None:
    _ep(session, None)
    run = request_run(session, "endpoint_health_check", params=None, trigger="manual", dry_run=True, requested_by=None)
    execute_run(session, run, settings)
    assert run.status is RunStatus.SUCCEEDED and run.result["dry_run"] is True
    assert run.result["newly_offline"] == 1  # it reports what it *would* do
    assert session.scalar(select(func.count()).select_from(Alert)) == 0
    assert session.scalars(select(Endpoint)).one().offline_alerted is False


def test_sensitive_workflow_needs_four_eyes(session: Session, settings: Settings) -> None:
    admin, admin2 = _user(session, "admin"), _user(session, "admin2")
    inc = svc.create_incident(session, title="x", severity=Severity.HIGH, actor=admin)
    run = request_run(
        session, "notify", params={"incident_id": inc.id}, trigger="manual", dry_run=False, requested_by=admin
    )
    assert run.status is RunStatus.PENDING_APPROVAL
    with pytest.raises(AutomationError):
        approve_run(session, run, admin, True)  # requester cannot approve their own run
    sent: list[str] = []
    approve_run(session, run, admin2, True)
    execute_run(session, run, settings, sender=lambda s, b, p: sent.append(s) or [{"channel": "test"}])
    assert run.status is RunStatus.SUCCEEDED and run.approved_by_name == "admin2"
    assert sent and "INC-" in sent[0]


def test_dry_run_of_sensitive_workflow_skips_approval_and_sends_nothing(session: Session, settings: Settings) -> None:
    admin = _user(session, "admin")
    inc = svc.create_incident(session, title="x", severity=Severity.HIGH, actor=admin)
    run = request_run(
        session, "notify", params={"incident_id": inc.id}, trigger="manual", dry_run=True, requested_by=admin
    )
    assert run.status is RunStatus.QUEUED
    execute_run(session, run, settings, sender=lambda *a: pytest.fail("dry run must not send"))  # type: ignore[arg-type,return-value]
    assert run.result["notifications"][0]["dry_run"] is True


def test_retry_then_fail_with_backoff(session: Session, settings: Settings) -> None:
    admin, admin2 = _user(session, "admin"), _user(session, "admin2")
    inc = svc.create_incident(session, title="x", severity=Severity.HIGH, actor=admin)
    run = request_run(
        session, "notify", params={"incident_id": inc.id}, trigger="manual", dry_run=False, requested_by=admin
    )
    approve_run(session, run, admin2, True)
    delays: list[float] = []

    def flaky(*_: Any) -> list[dict[str, Any]]:
        raise RetryableError("connection reset")

    execute_run(session, run, settings, sender=flaky, retry_delay_seconds=1, sleep=delays.append)
    assert run.status is RunStatus.FAILED and run.attempts == 3
    assert delays == [1, 2]  # exponential backoff between attempts
    assert "connection reset" in run.error


def test_conditional_approval_for_revocation(session: Session, settings: Settings) -> None:
    listing = request_run(
        session, "inactive_agents", params={"revoke": False}, trigger="manual", dry_run=False, requested_by=None
    )
    revoke = request_run(
        session, "inactive_agents", params={"revoke": True}, trigger="manual", dry_run=False, requested_by=None
    )
    assert listing.status is RunStatus.QUEUED and revoke.status is RunStatus.PENDING_APPROVAL


def test_invalid_parameters_rejected(session: Session) -> None:
    with pytest.raises(AutomationError):
        request_run(session, "daily_summary", params={"bogus": 1}, trigger="manual", dry_run=False, requested_by=None)
    with pytest.raises(AutomationError):
        request_run(session, "does_not_exist", params=None, trigger="manual", dry_run=False, requested_by=None)


def test_escalation_marks_unassigned_critical(session: Session, settings: Settings) -> None:
    old = datetime.now(UTC) - timedelta(hours=1)
    crit = svc.create_incident(session, title="c", severity=Severity.CRITICAL, actor="t", at=old)
    low = svc.create_incident(session, title="l", severity=Severity.LOW, actor="t", at=old)
    run = request_run(
        session, "escalate_critical", params={"notify": False}, trigger="manual", dry_run=False, requested_by=None
    )
    execute_run(session, run, settings)
    assert run.result["escalated"] == [crit.id]
    assert crit.escalated and not low.escalated


def test_daily_summary_and_retention(session: Session, settings: Settings) -> None:
    ep = _ep(session, datetime.now(UTC))
    session.add(
        MetricSample(
            endpoint_id=ep.id, collected_at=datetime.now(UTC) - timedelta(days=90), cpu_percent=1, memory_percent=1
        )
    )
    session.add(MetricSample(endpoint_id=ep.id, collected_at=datetime.now(UTC), cpu_percent=1, memory_percent=1))
    session.flush()
    run = request_run(session, "data_retention", params=None, trigger="manual", dry_run=False, requested_by=None)
    execute_run(session, run, settings)
    assert run.result["deleted"]["metric_samples"] == 1
    run = request_run(session, "daily_summary", params=None, trigger="manual", dry_run=False, requested_by=None)
    execute_run(session, run, settings)
    report = session.get(Report, run.result["report_id"])
    assert report is not None and "Daily Security Summary" in report.content_markdown


def test_scheduler_runs_due_workflows_once(db: Database, settings: Settings) -> None:
    first = run_due_workflows(db.session_factory, settings)
    second = run_due_workflows(db.session_factory, settings)
    assert len(first) >= 5 and second == []
    with db.session() as s:
        statuses = {r.workflow_key: r.status for r in s.scalars(select(AutomationRun))}
    assert "notify" not in statuses and "incident_report" not in statuses  # no schedule
    assert statuses["endpoint_health_check"] is RunStatus.SUCCEEDED


def test_webhook_signature_is_hmac_sha256() -> None:
    sig = sign_payload("k", "1700000000", b'{"a":1}')
    assert sig.startswith("sha256=") and len(sig) == 71
    assert sig != sign_payload("k", "1700000001", b'{"a":1}')  # timestamp bound (replay protection)


def test_automation_api_flow(
    client: TestClient, admin_h: dict[str, str], analyst_h: dict[str, str], viewer_h: dict[str, str]
) -> None:
    wfs = client.get("/api/v1/automation/workflows", headers=viewer_h).json()
    assert {w["key"] for w in wfs} >= {"notify", "daily_summary", "escalate_critical"}
    assert client.post("/api/v1/automation/workflows/daily_summary/run", json={}, headers=viewer_h).status_code == 403
    run = client.post(
        "/api/v1/automation/workflows/notify/run",
        headers=analyst_h,
        json={"parameters": {"subject": "hi", "message": "test"}},
    ).json()
    assert run["status"] == "pending_approval"
    assert client.post(f"/api/v1/automation/runs/{run['id']}/approve", headers=analyst_h).status_code == 403
    rejected = client.post(f"/api/v1/automation/runs/{run['id']}/reject", headers=admin_h).json()
    assert rejected["status"] == "rejected"
    assert client.get("/api/v1/overview", headers=viewer_h).json()["pending_approvals"] == 0


_ = Incident
