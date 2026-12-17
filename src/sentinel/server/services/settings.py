"""Runtime-tunable, non-secret platform settings stored in the database."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from sqlalchemy.orm import Session

from sentinel.common.timeutil import utcnow
from sentinel.server.models import SystemSetting


@dataclass(frozen=True)
class SettingSpec:
    default: Any
    minimum: int | None = None
    maximum: int | None = None
    choices: tuple[str, ...] | None = None
    description: str = ""


SPECS: dict[str, SettingSpec] = {
    "event_retention_days": SettingSpec(
        30, 1, 3650, description="Delete events, FIM history and connection history older than this"
    ),
    "metric_retention_days": SettingSpec(14, 1, 3650, description="Delete metric samples older than this"),
    "audit_retention_days": SettingSpec(
        365, 30, 3650, description="Delete audit log entries older than this (minimum 30)"
    ),
    "resolved_alert_retention_days": SettingSpec(
        90, 7, 3650, description="Delete resolved/false-positive alerts not linked to an incident"
    ),
    "alert_dedup_hours": SettingSpec(
        24, 1, 720, description="Repeat detections within this window update the existing alert"
    ),
    "correlation_window_minutes": SettingSpec(
        60, 5, 1440, description="Alerts on one endpoint within this window are grouped"
    ),
    "baseline_learning_minutes": SettingSpec(
        60, 0, 10080, description="New endpoints learn listening ports/peers for this long before alerting"
    ),
    "auto_create_incidents": SettingSpec(
        True, description="Automatically open incidents for correlated or critical alerts"
    ),
    "escalation_min_severity": SettingSpec(
        "critical", choices=("high", "critical"), description="Incidents at or above this severity are escalated"
    ),
    "escalation_unassigned_minutes": SettingSpec(
        15, 1, 1440, description="Escalate qualifying incidents still unassigned after this long"
    ),
}


class SettingsError(ValueError):
    pass


def validate_setting(key: str, value: Any) -> Any:
    spec = SPECS.get(key)
    if spec is None:
        raise SettingsError(f"unknown setting '{key}'")
    if isinstance(spec.default, bool):
        if not isinstance(value, bool):
            raise SettingsError(f"{key} must be true/false")
        return value
    if isinstance(spec.default, int):
        if isinstance(value, bool) or not isinstance(value, int):
            raise SettingsError(f"{key} must be an integer")
        if spec.minimum is not None and value < spec.minimum:
            raise SettingsError(f"{key} must be >= {spec.minimum}")
        if spec.maximum is not None and value > spec.maximum:
            raise SettingsError(f"{key} must be <= {spec.maximum}")
        return value
    if spec.choices and value not in spec.choices:
        raise SettingsError(f"{key} must be one of {', '.join(spec.choices)}")
    return value


def get_all(session: Session) -> dict[str, Any]:
    stored = {row.key: row.value for row in session.query(SystemSetting).all()}
    return {k: stored.get(k, spec.default) for k, spec in SPECS.items()}


def get(session: Session, key: str) -> Any:
    row = session.get(SystemSetting, key)
    return row.value if row is not None else SPECS[key].default


def set_value(session: Session, key: str, value: Any, actor: str) -> None:
    value = validate_setting(key, value)
    row = session.get(SystemSetting, key)
    if row is None:
        session.add(SystemSetting(key=key, value=value, updated_by=actor))
    else:
        row.value = value
        row.updated_by = actor
        row.updated_at = utcnow()
