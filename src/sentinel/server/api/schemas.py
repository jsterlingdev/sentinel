"""API request/response models. Inputs are strictly validated (lengths, enums, ranges)."""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from sentinel.server.models import AlertStatus, IncidentStatus, Role, RunStatus, Severity


class ORM(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class StrictInput(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class Page[T](BaseModel):
    items: list[T]
    total: int
    page: int
    page_size: int


# --------------------------------------------------------------------------- auth & users


class LoginRequest(StrictInput):
    username: Annotated[str, Field(min_length=1, max_length=64)]
    password: Annotated[str, Field(min_length=1, max_length=256)]


class UserOut(ORM):
    id: int
    username: str
    email: str
    full_name: str
    role: Role
    is_active: bool
    last_login_at: datetime | None
    created_at: datetime


class TokenResponse(BaseModel):
    access_token: str
    token_type: Literal["bearer"] = "bearer"  # noqa: S105 - OAuth token type name
    expires_in: int
    user: UserOut
    permissions: list[str]


class ChangePasswordRequest(StrictInput):
    current_password: Annotated[str, Field(max_length=256)]
    new_password: Annotated[str, Field(min_length=12, max_length=256)]


class UserCreate(StrictInput):
    username: Annotated[str, Field(min_length=3, max_length=64, pattern=r"^[A-Za-z0-9_.-]+$")]
    password: Annotated[str, Field(min_length=12, max_length=256)]
    role: Role = Role.VIEWER
    email: Annotated[str, Field(max_length=254)] = ""
    full_name: Annotated[str, Field(max_length=128)] = ""


class UserUpdate(StrictInput):
    role: Role | None = None
    is_active: bool | None = None
    full_name: Annotated[str, Field(max_length=128)] | None = None
    email: Annotated[str, Field(max_length=254)] | None = None
    password: Annotated[str, Field(min_length=12, max_length=256)] | None = None


# --------------------------------------------------------------------------- endpoints


class EnrollmentTokenCreate(StrictInput):
    description: Annotated[str, Field(max_length=200)] = ""
    hours: Annotated[int, Field(ge=1, le=720)] = 24


class EnrollmentTokenOut(ORM):
    id: int
    token_prefix: str
    description: str
    created_at: datetime
    expires_at: datetime
    used_at: datetime | None
    endpoint_id: str | None
    revoked: bool


class EnrollmentTokenCreated(EnrollmentTokenOut):
    token: str  # shown exactly once


class EndpointOut(ORM):
    id: str
    hostname: str
    os_family: str
    os_name: str
    os_version: str
    architecture: str
    ip_addresses: list[str]
    agent_version: str
    enrolled_at: datetime
    last_seen_at: datetime | None
    boot_time: datetime | None
    revoked: bool
    is_demo: bool
    status: str = "unknown"
    latest_metrics: dict[str, Any] | None
    fim_summary: dict[str, Any] | None
    collector_errors: list[str]
    tags: list[str]
    open_alerts: int = 0


class MetricOut(ORM):
    collected_at: datetime
    cpu_percent: float
    memory_percent: float
    disk_max_percent: float
    process_count: int


class ProcessOut(ORM):
    pid: int
    ppid: int | None
    name: str
    exe: str
    cmdline: str
    username: str
    memory_percent: float
    create_time: datetime | None


class ServiceOut(ORM):
    name: str
    display_name: str
    status: str
    start_type: str


class SoftwareOut(ORM):
    name: str
    version: str
    publisher: str


class ListeningOut(ORM):
    id: int
    endpoint_id: str
    protocol: str
    address: str
    port: int
    process_name: str
    pid: int | None
    first_seen_at: datetime
    last_seen_at: datetime
    is_active: bool
    in_baseline: bool


class ConnectionOut(ORM):
    endpoint_id: str
    protocol: str
    local_address: str
    local_port: int
    remote_address: str
    remote_port: int
    status: str
    pid: int | None
    process_name: str
    observed_at: datetime


class ConnectionHistoryOut(ORM):
    endpoint_id: str
    protocol: str
    remote_address: str
    remote_port: int
    process_name: str
    first_seen_at: datetime
    last_seen_at: datetime
    times_seen: int


# --------------------------------------------------------------------------- events/FIM


class EventOut(ORM):
    id: int
    endpoint_id: str | None
    category: str
    event_type: str
    severity: Severity
    occurred_at: datetime
    received_at: datetime
    source: str
    username: str
    source_ip: str
    message: str
    data: dict[str, Any]
    is_demo: bool


class FimFileOut(ORM):
    endpoint_id: str
    path: str
    sha256: str | None
    size_bytes: int | None
    status: str
    last_change: str
    last_changed_at: datetime
    change_count: int


class FimEventOut(ORM):
    id: int
    endpoint_id: str
    path: str
    change_type: str
    old_sha256: str | None
    new_sha256: str | None
    size_bytes: int | None
    detected_at: datetime
    is_demo: bool


# --------------------------------------------------------------------------- alerts & rules


class AlertOut(ORM):
    id: int
    rule_id: str
    title: str
    severity: Severity
    status: AlertStatus
    endpoint_id: str | None
    hostname: str | None = None
    explanation: str
    evidence: list[dict[str, Any]]
    mitre: list[dict[str, str]]
    occurrence_count: int
    first_seen_at: datetime
    last_seen_at: datetime
    incident_id: int | None
    resolved_at: datetime | None
    is_demo: bool


class AlertStatusUpdate(StrictInput):
    status: AlertStatus


class SuppressRequest(StrictInput):
    match_key: Annotated[str, Field(min_length=1, max_length=64)]
    reason: Annotated[str, Field(min_length=5, max_length=500)]
    scope: Literal["endpoint", "global"] = "endpoint"
    expires_in_days: Annotated[int, Field(ge=1, le=365)] | None = 30


class SuppressionOut(ORM):
    id: int
    rule_id: str
    endpoint_id: str | None
    match_key: str
    match_value: str
    reason: str
    created_at: datetime
    expires_at: datetime | None
    hit_count: int


class RuleUpdate(StrictInput):
    enabled: bool | None = None
    severity_override: Severity | None = None
    clear_severity_override: bool = False
    parameters: dict[str, Any] | None = None


# --------------------------------------------------------------------------- incidents


class IncidentCreate(StrictInput):
    title: Annotated[str, Field(min_length=3, max_length=300)]
    severity: Severity
    description: Annotated[str, Field(max_length=10_000)] = ""
    alert_ids: Annotated[list[int], Field(max_length=200)] = []


class IncidentUpdate(StrictInput):
    title: Annotated[str, Field(min_length=3, max_length=300)] | None = None
    severity: Severity | None = None
    description: Annotated[str, Field(max_length=10_000)] | None = None


class IncidentStatusChange(StrictInput):
    status: IncidentStatus
    resolution_summary: Annotated[str, Field(max_length=10_000)] = ""
    root_cause: Annotated[str, Field(max_length=10_000)] = ""


class IncidentAssign(StrictInput):
    assignee_id: int | None


class NoteCreate(StrictInput):
    body: Annotated[str, Field(min_length=1, max_length=10_000)]


class EvidenceCreate(StrictInput):
    kind: Literal["alert", "event", "file", "log", "screenshot", "other"]
    title: Annotated[str, Field(min_length=1, max_length=300)]
    content: Annotated[str, Field(max_length=50_000)] = ""
    data: dict[str, Any] = {}


class LinkAlerts(StrictInput):
    alert_ids: Annotated[list[int], Field(min_length=1, max_length=200)]


class NoteOut(ORM):
    id: int
    author_name: str
    body: str
    created_at: datetime


class EvidenceOut(ORM):
    id: int
    kind: str
    title: str
    content: str
    data: dict[str, Any]
    sha256: str
    added_by_name: str
    created_at: datetime


class TimelineOut(ORM):
    id: int
    at: datetime
    actor: str
    kind: str
    message: str


class IncidentSummaryOut(ORM):
    id: int
    title: str
    severity: Severity
    status: IncidentStatus
    assignee_id: int | None
    assignee_name: str | None = None
    created_at: datetime
    updated_at: datetime
    resolved_at: datetime | None
    closed_at: datetime | None
    escalated: bool
    is_demo: bool
    alert_count: int = 0


class IncidentOut(IncidentSummaryOut):
    description: str
    resolution_summary: str
    root_cause: str
    alerts: list[AlertOut]
    notes: list[NoteOut]
    evidence: list[EvidenceOut]
    timeline: list[TimelineOut]


# --------------------------------------------------------------------------- automation/reports


class WorkflowUpdate(StrictInput):
    enabled: bool | None = None
    interval_seconds: Annotated[int, Field(ge=30, le=7 * 86400)] | None = None
    parameters: dict[str, Any] | None = None


class RunRequest(StrictInput):
    parameters: dict[str, Any] = {}
    dry_run: bool = False


class RunOut(ORM):
    id: int
    workflow_key: str
    trigger: str
    status: RunStatus
    dry_run: bool
    attempts: int
    parameters: dict[str, Any]
    result: dict[str, Any]
    error: str
    requested_by_name: str
    approved_by_name: str
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None


class ReportSummaryOut(ORM):
    id: int
    kind: str
    title: str
    period_start: datetime | None
    period_end: datetime | None
    incident_id: int | None
    created_by: str
    created_at: datetime
    includes_demo_data: bool


class ReportOut(ReportSummaryOut):
    content_markdown: str


class AuditOut(ORM):
    id: int
    at: datetime
    actor: str
    action: str
    target_type: str
    target_id: str
    outcome: str
    ip_address: str
    details: dict[str, Any]


class SettingsPatch(StrictInput):
    values: dict[str, Any]


class AssistantAsk(StrictInput):
    task: Literal["summarize_alerts", "explain_rule", "investigate_alert", "draft_incident_report", "explain_term"]
    alert_ids: Annotated[list[int], Field(max_length=50)] = []
    incident_id: int | None = None
    rule_id: Annotated[str, Field(max_length=64)] | None = None
    term: Annotated[str, Field(max_length=100)] | None = None
    question: Annotated[str, Field(max_length=1000)] = ""
