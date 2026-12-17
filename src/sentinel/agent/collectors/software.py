"""Installed software inventory, where the OS exposes it without elevation."""

from __future__ import annotations

import shutil
import subprocess
import sys

from sentinel.common.schemas import SoftwareInfo

_WINDOWS_UNINSTALL_KEYS = [
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
    r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
]


def _windows_software() -> list[SoftwareInfo]:
    if sys.platform != "win32":
        return []
    import winreg

    found: dict[tuple[str, str], SoftwareInfo] = {}
    for hive in (winreg.HKEY_LOCAL_MACHINE, winreg.HKEY_CURRENT_USER):
        for path in _WINDOWS_UNINSTALL_KEYS:
            try:
                root = winreg.OpenKey(hive, path)
            except OSError:
                continue
            with root:
                for index in range(winreg.QueryInfoKey(root)[0]):
                    try:
                        with winreg.OpenKey(root, winreg.EnumKey(root, index)) as sub:
                            name = str(winreg.QueryValueEx(sub, "DisplayName")[0])
                            version = _reg_str(winreg, sub, "DisplayVersion")
                            publisher = _reg_str(winreg, sub, "Publisher")
                    except OSError:
                        continue
                    key = (name, version)
                    found[key] = SoftwareInfo(
                        name=name[:256], version=version[:256], publisher=publisher[:256]
                    )
    return sorted(found.values(), key=lambda s: s.name.lower())


def _reg_str(winreg_mod: object, key: object, value: str) -> str:
    try:
        return str(winreg_mod.QueryValueEx(key, value)[0])  # type: ignore[attr-defined]
    except OSError:
        return ""


def parse_dpkg_output(output: str) -> list[SoftwareInfo]:
    items: list[SoftwareInfo] = []
    for line in output.splitlines():
        parts = line.split("\t")
        if len(parts) >= 2 and parts[0]:
            items.append(
                SoftwareInfo(
                    name=parts[0][:256],
                    version=parts[1][:256],
                    publisher=(parts[2] if len(parts) > 2 else "")[:256],
                )
            )
    return items


def _linux_software() -> list[SoftwareInfo]:
    if dpkg := shutil.which("dpkg-query"):
        argv = [dpkg, "-W", "-f=${Package}\t${Version}\t${Maintainer}\n"]
    elif rpm := shutil.which("rpm"):
        argv = [rpm, "-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\t%{VENDOR}\n"]
    else:
        return []
    proc = subprocess.run(  # noqa: S603 - fixed argv, no shell
        argv, capture_output=True, text=True, timeout=60, check=False
    )
    return parse_dpkg_output(proc.stdout)


def collect_software(os_family: str) -> list[SoftwareInfo]:
    if os_family == "windows":
        return _windows_software()[:5000]
    if os_family == "linux":
        return _linux_software()[:5000]
    return []
