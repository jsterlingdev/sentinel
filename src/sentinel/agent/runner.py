"""Collection scheduler: decides which collectors are due and assembles a TelemetryBatch."""

from __future__ import annotations

import json
import logging
import signal
import threading
import time
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

from sentinel import __version__
from sentinel.agent.client import (
    AuthenticationRevokedError,
    Backoff,
    TelemetryUploader,
    TransientUploadError,
)
from sentinel.agent.collectors.network import collect_network
from sentinel.agent.collectors.processes import collect_processes
from sentinel.agent.collectors.security_logs import collect_security_events
from sentinel.agent.collectors.services import collect_services
from sentinel.agent.collectors.software import collect_software
from sentinel.agent.collectors.system import collect_host_info, collect_metrics
from sentinel.agent.config import AgentConfig
from sentinel.agent.fim import FileIntegrityMonitor
from sentinel.common.schemas import TelemetryBatch

log = logging.getLogger(__name__)


class Collector:
    """Builds batches. Kept separate from the network loop so it can run standalone."""

    def __init__(self, config: AgentConfig, clock: Callable[[], float] = time.monotonic) -> None:
        self.config = config
        self._clock = clock
        self._next_due: dict[str, float] = {}
        self._state: dict[str, Any] = self._load_state()
        self.fim = FileIntegrityMonitor(config.fim, config.state_dir) if config.fim.paths else None

    def _load_state(self) -> dict[str, Any]:
        try:
            loaded: dict[str, Any] = json.loads(self.config.state_path.read_text(encoding="utf-8"))
            return loaded
        except (OSError, ValueError):
            return {}

    def _save_state(self) -> None:
        self.config.state_dir.mkdir(parents=True, exist_ok=True)
        self.config.state_path.write_text(json.dumps(self._state), encoding="utf-8")

    def due(self, name: str) -> bool:
        now = self._clock()
        if now >= self._next_due.get(name, 0.0):
            self._next_due[name] = now + self.config.intervals[name]
            return True
        return False

    def collect(self, force_all: bool = False) -> TelemetryBatch:
        host = collect_host_info()
        errors: list[str] = []
        batch: dict[str, Any] = {
            "agent_version": __version__,
            "collected_at": datetime.now(UTC),
            "host": host,
        }

        def run(name: str, fn: Callable[[], None]) -> None:
            if not (force_all or self.due(name)):
                return
            try:
                fn()
            except Exception as exc:  # one broken collector must not stop the others
                log.exception("collector failed", extra={"collector": name})
                errors.append(f"{name}: {exc.__class__.__name__}")

        def metrics() -> None:
            batch["metrics"] = collect_metrics()

        def processes() -> None:
            batch["processes"] = collect_processes()

        def network() -> None:
            batch["connections"], batch["listening"] = collect_network()

        def services() -> None:
            batch["services"] = collect_services(host.os_family)

        def software() -> None:
            batch["software"] = collect_software(host.os_family)

        def security_logs() -> None:
            events, errs = collect_security_events(host.os_family, self._state)
            batch["security_events"] = events
            errors.extend(errs)

        def fim() -> None:
            if self.fim is not None:
                batch["fim_changes"] = self.fim.check()
                batch["fim_summary"] = self.fim.summary()

        for name, fn in [
            ("metrics", metrics),
            ("processes", processes),
            ("network", network),
            ("services", services),
            ("software", software),
            ("security_logs", security_logs),
            ("fim", fim),
        ]:
            run(name, fn)

        batch["collector_errors"] = errors[:50]
        self._save_state()
        return TelemetryBatch.model_validate(batch)


class AgentLoop:
    TICK_SECONDS = 5.0

    def __init__(self, collector: Collector, uploader: TelemetryUploader) -> None:
        self._collector = collector
        self._uploader = uploader
        self._stop = threading.Event()
        self._backoff = Backoff()

    def stop(self, *_: object) -> None:
        log.info("shutdown requested")
        self._stop.set()

    def run(self) -> int:
        signal.signal(signal.SIGINT, self.stop)
        signal.signal(signal.SIGTERM, self.stop)
        log.info("agent started", extra={"server": self._collector.config.server_url})
        while not self._stop.is_set():
            batch = self._collector.collect()
            try:
                result = self._uploader.submit(batch)
                if result and (result.alerts_created or result.alerts_updated):
                    log.info(
                        "server raised alerts",
                        extra={"created": result.alerts_created, "updated": result.alerts_updated},
                    )
                self._backoff.reset()
                self._stop.wait(self.TICK_SECONDS)
            except AuthenticationRevokedError:
                log.error("agent credentials rejected; re-enroll this agent")
                return 2
            except TransientUploadError as exc:
                delay = exc.retry_after or self._backoff.next_delay()
                log.warning(
                    "upload failed; will retry",
                    extra={"reason": str(exc), "retry_in": round(delay, 1),
                           "spooled": self._uploader.spooled},
                )
                self._stop.wait(delay)
        self._uploader.close()
        return 0
