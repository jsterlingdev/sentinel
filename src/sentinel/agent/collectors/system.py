"""Host identity and resource utilisation."""

from __future__ import annotations

import os
import platform
import socket
import time
from datetime import UTC, datetime

import psutil

from sentinel.common.schemas import DiskUsage, HostInfo, Metrics

_SKIP_FSTYPES = {"squashfs", "tmpfs", "devtmpfs", "overlay", "proc", "sysfs", "cgroup2"}


def os_family() -> str:
    system = platform.system().lower()
    return system if system in {"windows", "linux", "darwin"} else "other"


def collect_host_info() -> HostInfo:
    addresses: list[str] = []
    for nic, addrs in psutil.net_if_addrs().items():
        if nic.lower().startswith(("lo", "loopback")):
            continue
        for addr in addrs:
            if addr.family in (socket.AF_INET, socket.AF_INET6) and not addr.address.startswith(
                ("127.", "::1", "fe80")
            ):
                addresses.append(addr.address.split("%")[0])
    return HostInfo(
        hostname=socket.gethostname()[:256],
        os_family=os_family(),
        os_name=platform.system() or "unknown",
        os_version=platform.version()[:256] or "unknown",
        kernel=platform.release()[:256],
        architecture=platform.machine()[:256],
        boot_time=datetime.fromtimestamp(psutil.boot_time(), UTC),
        ip_addresses=sorted(set(addresses))[:64],
    )


def collect_disks() -> list[DiskUsage]:
    disks: list[DiskUsage] = []
    for part in psutil.disk_partitions(all=False):
        if part.fstype in _SKIP_FSTYPES or "cdrom" in part.opts:
            continue
        try:
            usage = psutil.disk_usage(part.mountpoint)
        except (PermissionError, OSError):
            continue  # removable drive with no media, or a mount we may not read
        disks.append(
            DiskUsage(
                mountpoint=part.mountpoint,
                fstype=part.fstype,
                total_bytes=usage.total,
                used_bytes=usage.used,
                percent=usage.percent,
            )
        )
    return disks[:64]


def collect_metrics(cpu_sample_seconds: float = 0.5) -> Metrics:
    memory = psutil.virtual_memory()
    load: list[float] = []
    if hasattr(os, "getloadavg"):
        load = [round(x, 2) for x in os.getloadavg()]
    return Metrics(
        cpu_percent=min(psutil.cpu_percent(interval=cpu_sample_seconds), 100.0),
        memory_percent=memory.percent,
        memory_total_bytes=memory.total,
        swap_percent=psutil.swap_memory().percent,
        load_average=load,
        uptime_seconds=max(int(time.time() - psutil.boot_time()), 0),
        process_count=len(psutil.pids()),
        disks=collect_disks(),
    )
