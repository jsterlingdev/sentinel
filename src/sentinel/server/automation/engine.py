"""Automation run lifecycle: request -> (approval) -> execute with retries -> record result."""

from __future__ import annotations

import logging
import time
from collections.abc import Callable
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from sentinel.common.timeutil import utcnow
from sentinel.server import audit
from sentinel.server.automation.notifications import NotificationConfigError, RetryableError
from sentinel.server.automation.workflows import (
    WORKFLOWS,
    Sender,
    WorkflowContext,
    WorkflowInputError,
)
from sentinel.server.config import Settings
from sentinel.server.models import AutomationRun, AutomationWorkflowConfig, RunStatus, User
from sentinel.server.realtime import _PENDING_KEY, queue_broadcast

log = logging.getLogger(__name__)


class AutomationError(ValueError):
    pass


def get_config(session: Session, key: str) -> AutomationWorkflowConfig:
    cfg = session.get(AutomationWorkflowConfig, key)
    if cfg is None:
        wf = WORKFLOWS[key]
        cfg = AutomationWorkflowConfig(
            key=key, enabled=wf.default_enabled, interval_seconds=wf.default_interval_seconds, parameters={}
        )
        session.add(cfg)
        session.flush()
    return cfg


def request_run(
    session: Session,
    key: str,
    *,
    params: dict[str, Any] | None,
    trigger: str,
    dry_run: bool,
    requested_by: User | None,
) -> AutomationRun:
    workflow = WORKFLOWS.get(key)
    if workflow is None:
        raise AutomationError(f"unknown workflow '{key}'")
    cfg = get_config(session, key)
    try:
        merged = workflow.validate({**cfg.parameters, **(params or {})})
    except WorkflowInputError as exc:
        raise AutomationError(str(exc)) from exc
    needs_approval = workflow.requires_approval(merged) and not dry_run
    run = AutomationRun(
        workflow_key=key,
        trigger=trigger,
        status=RunStatus.PENDING_APPROVAL if needs_approval else RunStatus.QUEUED,
        dry_run=dry_run,
        parameters=merged,
        requested_by_id=requested_by.id if requested_by else None,
        requested_by_name=requested_by.username if requested_by else "scheduler",
    )
    session.add(run)
    session.flush()
    return run


def approve_run(session: Session, run: AutomationRun, approver: User, approve: bool) -> None:
    if run.status is not RunStatus.PENDING_APPROVAL:
        raise AutomationError("run is not awaiting approval")
    if run.requested_by_id is not None and run.requested_by_id == approver.id:
        raise AutomationError("a run must be approved by someone other than the requester")
    run.approved_by_name = approver.username
    run.status = RunStatus.QUEUED if approve else RunStatus.REJECTED
    if not approve:
        run.finished_at = utcnow()
    audit.record(
        session,
        action="automation.approve" if approve else "automation.reject",
        actor=approver,
        target_type="automation_run",
        target_id=run.id,
        details={"workflow": run.workflow_key},
    )


def execute_run(
    session: Session,
    run: AutomationRun,
    settings: Settings,
    *,
    sender: Sender | None = None,
    retry_delay_seconds: float = 2.0,
    sleep: Callable[[float], None] = time.sleep,
) -> AutomationRun:
    """Execute a queued run. Each attempt runs in a SAVEPOINT so a failed attempt leaves no
    partial changes; dry runs always roll their savepoint back."""
    if run.status is not RunStatus.QUEUED:
        raise AutomationError(f"run is {run.status.value}, not queued")
    workflow = WORKFLOWS[run.workflow_key]
    run.status = RunStatus.RUNNING
    run.started_at = utcnow()
    session.flush()

    last_error = ""
    for attempt in range(1, workflow.max_attempts + 1):
        run.attempts = attempt
        ctx = WorkflowContext(
            session=session,
            settings=settings,
            params=dict(run.parameters),
            dry_run=run.dry_run,
            now=utcnow(),
            actor=f"automation:{run.workflow_key}",
            sender=sender,
        )
        pending_before = list(session.info.get(_PENDING_KEY, []))
        savepoint = session.begin_nested()
        try:
            result = workflow.run(ctx)
            session.flush()
            if run.dry_run:
                savepoint.rollback()
                session.info[_PENDING_KEY] = pending_before  # discard dry-run broadcasts
            else:
                savepoint.commit()
            run.status = RunStatus.SUCCEEDED
            run.result = {**result, "log": ctx.log, "dry_run": run.dry_run}
            run.error = ""
            break
        except RetryableError as exc:
            savepoint.rollback()
            session.info[_PENDING_KEY] = pending_before
            last_error = f"attempt {attempt}: {exc}"
            log.warning("automation attempt failed", extra={"run": run.id, "error": str(exc)})
            if attempt < workflow.max_attempts:
                sleep(retry_delay_seconds * (2 ** (attempt - 1)))
                continue
            run.status = RunStatus.FAILED
            run.error = f"gave up after {attempt} attempts; last error: {last_error}"
        except (WorkflowInputError, NotificationConfigError) as exc:
            savepoint.rollback()
            session.info[_PENDING_KEY] = pending_before
            run.status = RunStatus.FAILED
            run.error = f"{exc.__class__.__name__}: {exc}"
            break
        except Exception as exc:
            savepoint.rollback()
            session.info[_PENDING_KEY] = pending_before
            log.exception("automation workflow crashed", extra={"run": run.id})
            run.status = RunStatus.FAILED
            run.error = f"unexpected error: {exc.__class__.__name__}"  # details stay in server logs
            break

    run.finished_at = utcnow()
    queue_broadcast(
        session,
        "automation.run",
        {"id": run.id, "workflow": run.workflow_key, "status": run.status.value, "dry_run": run.dry_run},
    )
    return run


def run_due_workflows(session_factory: Callable[[], Session], settings: Settings) -> list[int]:
    """Called by the scheduler. Creates and executes runs for every enabled workflow whose
    interval elapsed. Approval-gated workflows are queued for approval, not executed."""
    executed: list[int] = []
    now = utcnow()
    with session_factory() as session:
        for key in WORKFLOWS:
            cfg = get_config(session, key)
            interval = cfg.interval_seconds
            if not cfg.enabled or not interval:
                continue
            if cfg.last_scheduled_at and (now - cfg.last_scheduled_at).total_seconds() < interval:
                continue
            cfg.last_scheduled_at = now
            run = request_run(session, key, params=None, trigger="schedule", dry_run=False, requested_by=None)
            if run.status is RunStatus.QUEUED:
                execute_run(session, run, settings)
            executed.append(run.id)
            session.commit()
        session.commit()
    return executed


def pending_approval_count(session: Session) -> int:
    return len(
        session.scalars(select(AutomationRun.id).where(AutomationRun.status == RunStatus.PENDING_APPROVAL)).all()
    )
