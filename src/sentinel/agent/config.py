"""Agent configuration (TOML) and credential storage."""

from __future__ import annotations

import json
import os
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from sentinel.agent.fim import FimSettings

DEFAULT_INTERVALS: dict[str, int] = {
    "metrics": 30,
    "processes": 60,
    "network": 60,
    "security_logs": 30,
    "services": 300,
    "software": 3600,
    "fim": 300,
}
MIN_INTERVAL_SECONDS = 5


@dataclass
class AgentConfig:
    server_url: str = "http://127.0.0.1:8000"
    state_dir: Path = Path("agent-state")
    verify_tls: bool = True
    ca_bundle: str = ""
    log_level: str = "INFO"
    request_timeout_seconds: float = 15.0
    max_spooled_batches: int = 200
    intervals: dict[str, int] = field(default_factory=lambda: dict(DEFAULT_INTERVALS))
    fim: FimSettings = field(default_factory=FimSettings)

    @property
    def credentials_path(self) -> Path:
        return self.state_dir / "credentials.json"

    @property
    def state_path(self) -> Path:
        return self.state_dir / "collector_state.json"

    @classmethod
    def load(cls, path: Path | None) -> AgentConfig:
        if path is None:
            return cls()
        data = tomllib.loads(path.read_text(encoding="utf-8"))
        return cls.from_dict(data)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> AgentConfig:
        cfg = cls()
        for key in ("server_url", "verify_tls", "ca_bundle", "log_level", "max_spooled_batches"):
            if key in data:
                setattr(cfg, key, data[key])
        if "request_timeout_seconds" in data:
            cfg.request_timeout_seconds = float(data["request_timeout_seconds"])
        if "state_dir" in data:
            cfg.state_dir = Path(data["state_dir"])
        for name, seconds in data.get("intervals", {}).items():
            if name not in DEFAULT_INTERVALS:
                raise ValueError(f"unknown collector interval '{name}'")
            cfg.intervals[name] = max(int(seconds), MIN_INTERVAL_SECONDS)
        fim = data.get("fim", {})
        cfg.fim = FimSettings(
            paths=list(fim.get("paths", [])),
            exclude=list(fim.get("exclude", FimSettings().exclude)),
            max_file_size_bytes=int(fim.get("max_file_size_bytes", FimSettings().max_file_size_bytes)),
            trust_mtime=bool(fim.get("trust_mtime", False)),
        )
        if not cfg.server_url.startswith(("https://", "http://")):
            raise ValueError("server_url must start with http:// or https://")
        return cfg

    def tls_verify(self) -> bool | str:
        if not self.verify_tls:
            return False
        return self.ca_bundle or True


@dataclass(frozen=True)
class AgentCredentials:
    agent_id: str
    agent_key: str
    server_url: str

    def save(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(
            {"agent_id": self.agent_id, "agent_key": self.agent_key, "server_url": self.server_url}
        )
        # Create with owner-only permissions (honoured on POSIX; on Windows the file inherits
        # the ACL of the agent's state directory, which should be restricted at install time).
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(payload)

    @classmethod
    def load(cls, path: Path) -> AgentCredentials | None:
        if not path.exists():
            return None
        data = json.loads(path.read_text(encoding="utf-8"))
        return cls(data["agent_id"], data["agent_key"], data["server_url"])
