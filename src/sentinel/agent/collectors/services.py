"""Service inventory. Windows uses the Service Control Manager via psutil; Linux asks systemd.

Both paths are strictly read-only: we enumerate, we never start/stop/configure.
"""

from __future__ import annotations

import shutil
import subprocess

import psutil

from sentinel.common.schemas import ServiceInfo


def _windows_services() -> list[ServiceInfo]:
    services: list[ServiceInfo] = []
    for svc in psutil.win_service_iter():  # type: ignore[attr-defined,unused-ignore]  # Windows-only API
        try:
            info = svc.as_dict()
        except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
            continue
        services.append(
            ServiceInfo(
                name=info.get("name", "")[:256],
                display_name=(info.get("display_name") or "")[:256],
                status=info.get("status", "unknown"),
                start_type=info.get("start_type") or "",
            )
        )
    return services


def parse_systemctl_output(output: str) -> list[ServiceInfo]:
    """Parse ``systemctl list-units --type=service --all --no-legend --plain`` output."""
    services: list[ServiceInfo] = []
    for line in output.splitlines():
        parts = line.split(None, 4)
        if len(parts) < 4 or not parts[0].endswith(".service"):
            continue
        unit, _load, active, sub = parts[:4]
        description = parts[4] if len(parts) > 4 else ""
        status = "running" if sub == "running" else ("stopped" if active != "active" else sub)
        services.append(
            ServiceInfo(
                name=unit.removesuffix(".service")[:256],
                display_name=description[:256],
                status=status,
            )
        )
    return services


def _linux_services() -> list[ServiceInfo]:
    systemctl = shutil.which("systemctl")
    if not systemctl:
        return []
    proc = subprocess.run(  # noqa: S603 - fixed argv, no shell, absolute binary path
        [systemctl, "list-units", "--type=service", "--all", "--no-legend", "--plain"],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    return parse_systemctl_output(proc.stdout)


def collect_services(os_family: str) -> list[ServiceInfo]:
    if os_family == "windows":
        return _windows_services()[:2000]
    if os_family == "linux":
        return _linux_services()[:2000]
    return []
