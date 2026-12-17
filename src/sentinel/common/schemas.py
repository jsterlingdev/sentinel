"""Telemetry contract shared by the agent and the server.

The agent serialises a :class:`TelemetryBatch` and the server validates it with the same
model, so the wire format is defined exactly once. Every field has an explicit bound so a
malicious or buggy agent cannot push unbounded data into the server.
"""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Annotated, Any

from pydantic import BaseModel, ConfigDict, Field

SCHEMA_VERSION = 1

ShortStr = Annotated[str, Field(max_length=256)]
PathStr = Annotated[str, Field(max_length=1024)]
LongStr = Annotated[str, Field(max_length=4096)]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class HostInfo(_Strict):
    hostname: ShortStr
    os_family: Annotated[str, Field(pattern=r"^(windows|linux|darwin|other)$")]
    os_name: ShortStr
    os_version: ShortStr
    kernel: ShortStr = ""
    architecture: ShortStr = ""
    boot_time: datetime
    ip_addresses: Annotated[list[ShortStr], Field(max_length=64)] = []


class DiskUsage(_Strict):
    mountpoint: PathStr
    fstype: ShortStr = ""
    total_bytes: int = Field(ge=0)
    used_bytes: int = Field(ge=0)
    percent: float = Field(ge=0, le=100)


class Metrics(_Strict):
    cpu_percent: float = Field(ge=0, le=100)
    memory_percent: float = Field(ge=0, le=100)
    memory_total_bytes: int = Field(ge=0)
    swap_percent: float = Field(ge=0, le=100, default=0)
    load_average: Annotated[list[float], Field(max_length=3)] = []
    uptime_seconds: int = Field(ge=0)
    process_count: int = Field(ge=0)
    disks: Annotated[list[DiskUsage], Field(max_length=64)] = []


class ProcessInfo(_Strict):
    pid: int = Field(ge=0)
    ppid: int | None = Field(default=None, ge=0)
    name: ShortStr
    exe: PathStr = ""
    cmdline: LongStr = ""
    username: ShortStr = ""
    cpu_percent: float = Field(ge=0, default=0)
    memory_percent: float = Field(ge=0, le=100, default=0)
    create_time: datetime | None = None


class Protocol(StrEnum):
    TCP = "tcp"
    UDP = "udp"


class ConnectionInfo(_Strict):
    protocol: Protocol
    local_address: ShortStr
    local_port: int = Field(ge=0, le=65535)
    remote_address: ShortStr = ""
    remote_port: int = Field(ge=0, le=65535, default=0)
    status: ShortStr = ""
    pid: int | None = Field(default=None, ge=0)
    process_name: ShortStr = ""


class ListeningPort(_Strict):
    protocol: Protocol
    address: ShortStr
    port: int = Field(ge=0, le=65535)
    pid: int | None = Field(default=None, ge=0)
    process_name: ShortStr = ""


class ServiceInfo(_Strict):
    name: ShortStr
    display_name: ShortStr = ""
    status: ShortStr
    start_type: ShortStr = ""


class SoftwareInfo(_Strict):
    name: ShortStr
    version: ShortStr = ""
    publisher: ShortStr = ""


class SecurityEventType(StrEnum):
    """Normalised security event types. OS-specific IDs are mapped onto these by the agent."""

    AUTH_FAILURE = "auth_failure"
    AUTH_SUCCESS = "auth_success"
    ACCOUNT_CREATED = "account_created"
    ACCOUNT_DELETED = "account_deleted"
    ADMIN_GROUP_CHANGE = "admin_group_change"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    SERVICE_STOPPED = "service_stopped"
    AUDIT_LOG_CLEARED = "audit_log_cleared"
    OTHER = "other"


class SecurityEvent(_Strict):
    event_type: SecurityEventType
    occurred_at: datetime
    source: ShortStr  # e.g. "windows:Security:4625" or "linux:/var/log/auth.log"
    username: ShortStr = ""
    source_ip: ShortStr = ""
    message: LongStr = ""
    raw: dict[str, str] = Field(default_factory=dict, max_length=32)


class FimChangeType(StrEnum):
    CREATED = "created"
    MODIFIED = "modified"
    DELETED = "deleted"


class FimChange(_Strict):
    path: PathStr
    change_type: FimChangeType
    old_sha256: Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")] | None = None
    new_sha256: Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")] | None = None
    size_bytes: int | None = Field(default=None, ge=0)
    modified_at: datetime | None = None
    detected_at: datetime


class FimSummary(_Strict):
    monitored_paths: Annotated[list[PathStr], Field(max_length=64)] = []
    files_tracked: int = Field(ge=0, default=0)
    baseline_created_at: datetime | None = None


class TelemetryBatch(_Strict):
    """One upload from an agent. Optional sections are omitted when not collected this cycle."""

    schema_version: int = SCHEMA_VERSION
    agent_version: ShortStr
    collected_at: datetime
    host: HostInfo
    metrics: Metrics | None = None
    processes: Annotated[list[ProcessInfo], Field(max_length=2000)] | None = None
    connections: Annotated[list[ConnectionInfo], Field(max_length=5000)] | None = None
    listening: Annotated[list[ListeningPort], Field(max_length=1000)] | None = None
    services: Annotated[list[ServiceInfo], Field(max_length=2000)] | None = None
    software: Annotated[list[SoftwareInfo], Field(max_length=5000)] | None = None
    security_events: Annotated[list[SecurityEvent], Field(max_length=1000)] = []
    fim_changes: Annotated[list[FimChange], Field(max_length=1000)] = []
    fim_summary: FimSummary | None = None
    collector_errors: Annotated[list[ShortStr], Field(max_length=50)] = []


class EnrollmentRequest(_Strict):
    enrollment_token: Annotated[str, Field(min_length=20, max_length=256)]
    host: HostInfo
    agent_version: ShortStr


class EnrollmentResponse(BaseModel):
    agent_id: str
    agent_key: str
    heartbeat_interval_seconds: int


class IngestResponse(BaseModel):
    accepted: bool
    alerts_created: int
    alerts_updated: int
    server_time: datetime
    config: dict[str, Any] = {}
