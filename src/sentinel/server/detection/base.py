"""Detection framework: rule interface, context and detection result."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, ClassVar, Protocol

from sentinel.common.schemas import TelemetryBatch
from sentinel.server.detection.mitre import Technique
from sentinel.server.models import Severity


@dataclass(frozen=True)
class EndpointRef:
    id: str
    hostname: str
    os_family: str
    enrolled_at: datetime
    is_demo: bool = False


@dataclass(frozen=True)
class EventView:
    event_type: str
    occurred_at: datetime
    username: str
    source_ip: str
    message: str


@dataclass(frozen=True)
class MetricView:
    collected_at: datetime
    cpu_percent: float
    memory_percent: float


class History(Protocol):
    """Read access to past observations. Implemented over SQL in production and over plain
    lists in unit tests, so every rule is testable without a database."""

    def events_since(self, endpoint_id: str, event_types: set[str], since: datetime) -> list[EventView]: ...

    def known_processes(self, endpoint_id: str) -> set[tuple[str, str]]: ...

    def previous_processes(self, endpoint_id: str) -> set[tuple[int, str]]:
        """(pid, cmdline) of every process in the endpoint's previous snapshot."""
        ...

    def listening_baseline(self, endpoint_id: str) -> set[tuple[str, int]]: ...

    def previous_service_states(self, endpoint_id: str) -> dict[str, str]: ...

    def known_peers(self, endpoint_id: str) -> set[tuple[str, int]]: ...

    def recent_metrics(self, endpoint_id: str, limit: int) -> list[MetricView]: ...


@dataclass
class Detection:
    """What a rule returns. ``dedup_key`` identifies "the same finding" for deduplication;
    ``attributes`` are the fields analysts can write suppressions against."""

    rule_id: str
    title: str
    severity: Severity
    explanation: str
    evidence: list[dict[str, Any]]
    dedup_key: str
    mitre: list[Technique] = field(default_factory=list)
    attributes: dict[str, str] = field(default_factory=dict)


@dataclass
class DetectionContext:
    endpoint: EndpointRef
    batch: TelemetryBatch
    now: datetime
    history: History
    learning: bool  # endpoint is still inside its baseline learning window


class Rule(ABC):
    id: ClassVar[str]
    name: ClassVar[str]
    description: ClassVar[str]
    category: ClassVar[str]
    default_severity: ClassVar[Severity]
    mitre: ClassVar[list[Technique]] = []
    default_params: ClassVar[dict[str, Any]] = {}
    false_positives: ClassVar[str] = ""
    evaluated_on: ClassVar[str] = "ingest"  # "ingest" or "schedule" (evaluated by automation)

    def __init__(self, params: dict[str, Any] | None = None, severity: Severity | None = None):
        self.params = {**self.default_params, **(params or {})}
        self.severity = severity or self.default_severity

    @abstractmethod
    def evaluate(self, ctx: DetectionContext) -> list[Detection]: ...

    def detection(self, **kwargs: Any) -> Detection:
        kwargs.setdefault("severity", self.severity)
        kwargs.setdefault("mitre", list(self.mitre))
        return Detection(rule_id=self.id, **kwargs)

    @classmethod
    def describe(cls) -> dict[str, Any]:
        return {
            "id": cls.id,
            "name": cls.name,
            "description": cls.description,
            "category": cls.category,
            "default_severity": cls.default_severity.value,
            "mitre": [t.as_dict() for t in cls.mitre],
            "default_params": cls.default_params,
            "false_positives": cls.false_positives,
            "evaluated_on": cls.evaluated_on,
        }


def validate_params(rule_cls: type[Rule], params: dict[str, Any]) -> dict[str, Any]:
    """Accept only known parameters with the same type as the default (bool/int/float/list)."""
    clean: dict[str, Any] = {}
    for key, value in params.items():
        if key not in rule_cls.default_params:
            raise ValueError(f"unknown parameter '{key}' for rule {rule_cls.id}")
        default = rule_cls.default_params[key]
        if isinstance(default, bool):
            if not isinstance(value, bool):
                raise ValueError(f"'{key}' must be a boolean")
        elif isinstance(default, int | float):
            if isinstance(value, bool) or not isinstance(value, int | float):
                raise ValueError(f"'{key}' must be a number")
            if value < 0:
                raise ValueError(f"'{key}' must be non-negative")
            value = type(default)(value)
        elif isinstance(default, list):
            if not isinstance(value, list) or not all(isinstance(v, str | int) for v in value):
                raise ValueError(f"'{key}' must be a list of strings or numbers")
            if len(value) > 500:
                raise ValueError(f"'{key}' has too many entries")
        clean[key] = value
    return clean
