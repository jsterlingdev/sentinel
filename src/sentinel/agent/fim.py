"""File integrity monitoring (FIM) with SHA-256.

Workflow:
1. ``create_baseline()`` hashes every file under the explicitly configured directories and
   persists ``{path: (sha256, size, mtime)}`` to the agent state directory.
2. ``check()`` re-scans, diffs against the baseline, returns created/modified/deleted
   changes and rolls the baseline forward, so each change is reported exactly once.
   The server keeps the full integrity history.

Only directories listed in the agent config are monitored, and filesystem roots are refused
so a typo cannot turn FIM into a whole-disk crawl.
"""

from __future__ import annotations

import fnmatch
import hashlib
import json
import logging
import os
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from sentinel.common.schemas import FimChange, FimChangeType, FimSummary

log = logging.getLogger(__name__)

CHUNK_SIZE = 1024 * 1024


class FimConfigError(ValueError):
    pass


@dataclass(frozen=True)
class FileRecord:
    sha256: str
    size: int
    mtime: float


@dataclass
class FimSettings:
    paths: list[str] = field(default_factory=list)
    exclude: list[str] = field(default_factory=lambda: ["*.tmp", "*.swp", "*~"])
    max_file_size_bytes: int = 50 * 1024 * 1024
    max_files: int = 20_000
    trust_mtime: bool = False  # True = skip re-hashing when size+mtime unchanged (faster, weaker)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(CHUNK_SIZE):
            digest.update(chunk)
    return digest.hexdigest()


def validate_monitored_paths(paths: list[str]) -> list[Path]:
    resolved: list[Path] = []
    for raw in paths:
        path = Path(raw).expanduser().resolve()
        if path.parent == path:
            raise FimConfigError(f"refusing to monitor filesystem root {path}")
        resolved.append(path)
    return resolved


class FileIntegrityMonitor:
    def __init__(self, settings: FimSettings, state_dir: Path) -> None:
        self.settings = settings
        self.roots = validate_monitored_paths(settings.paths)
        self.baseline_path = state_dir / "fim_baseline.json"
        self.baseline: dict[str, FileRecord] = {}
        self.baseline_created_at: datetime | None = None
        self._load()

    # ------------------------------------------------------------------ persistence
    def _load(self) -> None:
        if not self.baseline_path.exists():
            return
        try:
            data = json.loads(self.baseline_path.read_text(encoding="utf-8"))
            self.baseline = {p: FileRecord(**r) for p, r in data["files"].items()}
            self.baseline_created_at = datetime.fromisoformat(data["created_at"])
        except (OSError, ValueError, KeyError, TypeError):
            log.warning("FIM baseline unreadable; a new one will be created")
            self.baseline = {}

    def _save(self) -> None:
        self.baseline_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.baseline_path.with_suffix(".tmp")
        tmp.write_text(
            json.dumps(
                {
                    "created_at": (self.baseline_created_at or datetime.now(UTC)).isoformat(),
                    "files": {p: asdict(r) for p, r in self.baseline.items()},
                }
            ),
            encoding="utf-8",
        )
        tmp.replace(self.baseline_path)  # atomic on POSIX and Windows

    # ------------------------------------------------------------------ scanning
    def _excluded(self, name: str) -> bool:
        return any(fnmatch.fnmatch(name, pattern) for pattern in self.settings.exclude)

    def scan(self) -> dict[str, FileRecord]:
        records: dict[str, FileRecord] = {}
        for root in self.roots:
            if not root.exists():
                log.warning("FIM path does not exist", extra={"path": str(root)})
                continue
            candidates = [root] if root.is_file() else self._walk(root)
            for path in candidates:
                if len(records) >= self.settings.max_files:
                    log.warning("FIM max_files reached; remaining files skipped")
                    return records
                record = self._record_for(path)
                if record is not None:
                    records[str(path)] = record
        return records

    def _walk(self, root: Path) -> list[Path]:
        files: list[Path] = []
        # followlinks=False: a symlink inside a monitored dir must not escape the scope.
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            dirnames[:] = [d for d in dirnames if not self._excluded(d)]
            for name in filenames:
                if not self._excluded(name):
                    files.append(Path(dirpath) / name)
        return sorted(files)

    def _record_for(self, path: Path) -> FileRecord | None:
        try:
            if path.is_symlink() or not path.is_file():
                return None
            stat = path.stat()
            if stat.st_size > self.settings.max_file_size_bytes:
                return None
            previous = self.baseline.get(str(path))
            if (
                self.settings.trust_mtime
                and previous
                and previous.size == stat.st_size
                and previous.mtime == stat.st_mtime
            ):
                return previous
            return FileRecord(sha256_file(path), stat.st_size, stat.st_mtime)
        except (PermissionError, FileNotFoundError, OSError):
            return None  # vanished mid-scan or unreadable; next cycle will reconcile

    # ------------------------------------------------------------------ public API
    def create_baseline(self) -> int:
        self.baseline = self.scan()
        self.baseline_created_at = datetime.now(UTC)
        self._save()
        return len(self.baseline)

    @staticmethod
    def diff(
        old: dict[str, FileRecord], new: dict[str, FileRecord], now: datetime
    ) -> list[FimChange]:
        changes: list[FimChange] = []
        for path in sorted(new.keys() - old.keys()):
            rec = new[path]
            changes.append(
                FimChange(
                    path=path,
                    change_type=FimChangeType.CREATED,
                    new_sha256=rec.sha256,
                    size_bytes=rec.size,
                    modified_at=datetime.fromtimestamp(rec.mtime, UTC),
                    detected_at=now,
                )
            )
        for path in sorted(old.keys() - new.keys()):
            changes.append(
                FimChange(
                    path=path,
                    change_type=FimChangeType.DELETED,
                    old_sha256=old[path].sha256,
                    detected_at=now,
                )
            )
        for path in sorted(old.keys() & new.keys()):
            before, after = old[path], new[path]
            if before.sha256 != after.sha256:
                changes.append(
                    FimChange(
                        path=path,
                        change_type=FimChangeType.MODIFIED,
                        old_sha256=before.sha256,
                        new_sha256=after.sha256,
                        size_bytes=after.size,
                        modified_at=datetime.fromtimestamp(after.mtime, UTC),
                        detected_at=now,
                    )
                )
        return changes

    def check(self) -> list[FimChange]:
        if not self.roots:
            return []
        if self.baseline_created_at is None:
            self.create_baseline()
            return []
        current = self.scan()
        changes = self.diff(self.baseline, current, datetime.now(UTC))
        if changes:
            self.baseline = current
            self._save()
        return changes

    def summary(self) -> FimSummary:
        return FimSummary(
            monitored_paths=[str(p) for p in self.roots],
            files_tracked=len(self.baseline),
            baseline_created_at=self.baseline_created_at,
        )
