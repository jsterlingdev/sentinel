"""Running process inventory (read-only)."""

from __future__ import annotations

from datetime import UTC, datetime

import psutil

from sentinel.common.schemas import ProcessInfo

_ATTRS = ["pid", "ppid", "name", "exe", "cmdline", "username", "memory_percent", "create_time"]


def collect_processes(limit: int = 2000) -> list[ProcessInfo]:
    """Snapshot running processes.

    Processes owned by other users may deny access to ``exe``/``cmdline`` when the agent is
    not elevated; those fields are left blank rather than failing the whole collection.
    """
    results: list[ProcessInfo] = []
    for proc in psutil.process_iter(_ATTRS, ad_value=None):
        info = proc.info
        if info.get("pid") is None:
            continue
        cmdline = info.get("cmdline") or []
        created = info.get("create_time")
        results.append(
            ProcessInfo(
                pid=info["pid"],
                ppid=info.get("ppid"),
                name=(info.get("name") or "")[:256] or f"pid-{info['pid']}",
                exe=(info.get("exe") or "")[:1024],
                cmdline=" ".join(cmdline)[:4096],
                username=(info.get("username") or "")[:256],
                memory_percent=round(min(info.get("memory_percent") or 0.0, 100.0), 2),
                create_time=datetime.fromtimestamp(created, UTC) if created else None,
            )
        )
    # Highest memory consumers first so truncation keeps the most relevant entries.
    results.sort(key=lambda p: p.memory_percent, reverse=True)
    return results[:limit]
