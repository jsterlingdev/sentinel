"""Process behaviour rules."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import ClassVar

from sentinel.common.schemas import ProcessInfo
from sentinel.server.detection.base import Detection, DetectionContext, Rule
from sentinel.server.detection.mitre import techniques
from sentinel.server.models import Severity


@dataclass(frozen=True)
class ProcessIndicator:
    id: str
    description: str
    pattern: re.Pattern[str]
    field: str  # "cmdline" | "name" | "exe"
    severity: Severity
    mitre: tuple[str, ...]


_I = ProcessIndicator
INDICATORS: list[ProcessIndicator] = [
    _I(
        "ps_encoded",
        "PowerShell with an encoded command",
        re.compile(r"powershell(\.exe)?\b.*\s-(e|ec|enc|encodedcommand)\s+[A-Za-z0-9+/=]{20,}", re.I),
        "cmdline",
        Severity.HIGH,
        ("T1059.001", "T1027"),
    ),
    _I(
        "ps_download_cradle",
        "PowerShell download-and-execute cradle",
        re.compile(r"(iex|invoke-expression).{0,80}(downloadstring|invoke-webrequest|iwr|net\.webclient)", re.I),
        "cmdline",
        Severity.HIGH,
        ("T1059.001", "T1105"),
    ),
    _I(
        "certutil_download",
        "certutil used to download a file",
        re.compile(r"certutil(\.exe)?\b.*-urlcache.*(http|ftp)", re.I),
        "cmdline",
        Severity.HIGH,
        ("T1105",),
    ),
    _I(
        "bitsadmin_transfer",
        "bitsadmin used to transfer a file",
        re.compile(r"bitsadmin(\.exe)?\b.*/transfer", re.I),
        "cmdline",
        Severity.MEDIUM,
        ("T1105",),
    ),
    _I(
        "mshta_remote",
        "mshta executing remote or inline script",
        re.compile(r"mshta(\.exe)?\b.*(https?:|javascript:|vbscript:)", re.I),
        "cmdline",
        Severity.HIGH,
        ("T1218.005",),
    ),
    _I(
        "regsvr32_squiblydoo",
        "regsvr32 loading a remote scriptlet",
        re.compile(r"regsvr32(\.exe)?\b.*/i:\s*https?:", re.I),
        "cmdline",
        Severity.HIGH,
        ("T1218.010",),
    ),
    _I(
        "rundll32_js",
        "rundll32 executing script",
        re.compile(r"rundll32(\.exe)?\b.*javascript:", re.I),
        "cmdline",
        Severity.HIGH,
        ("T1218.011",),
    ),
    _I(
        "lsass_dump",
        "Possible LSASS memory dump",
        re.compile(r"(comsvcs(\.dll)?.*minidump|procdump.*lsass|sekurlsa::)", re.I),
        "cmdline",
        Severity.CRITICAL,
        ("T1003.001",),
    ),
    _I(
        "credential_tool",
        "Known credential-dumping tool name",
        re.compile(r"^(mimikatz|pwdump\d?|gsecdump|lazagne)(\.exe)?$", re.I),
        "name",
        Severity.CRITICAL,
        ("T1003",),
    ),
    _I(
        "reverse_shell",
        "Shell spawned with a network redirection (reverse shell pattern)",
        re.compile(r"(bash|sh)\s+-i\s*>&\s*/dev/tcp/|nc(at)?\s+.*-e\s+/bin/(ba)?sh", re.I),
        "cmdline",
        Severity.CRITICAL,
        ("T1059.004",),
    ),
    _I(
        "temp_execution",
        "Executable running from a temporary/download directory",
        re.compile(r"([\\/](temp|tmp)[\\/]|\\downloads\\|\\appdata\\local\\temp\\|^/dev/shm/)", re.I),
        "exe",
        Severity.MEDIUM,
        (),
    ),
]

# Windows system binaries and the only directories they legitimately run from.
_SYSTEM_BINARIES = {
    "svchost.exe",
    "lsass.exe",
    "csrss.exe",
    "winlogon.exe",
    "services.exe",
    "smss.exe",
    "wininit.exe",
    "explorer.exe",
    "spoolsv.exe",
}
_SYSTEM_DIRS = (r"c:\windows\system32", r"c:\windows\syswow64", r"c:\windows")


class SuspiciousProcessRule(Rule):
    id = "process.suspicious"
    name = "Suspicious process activity"
    description = (
        "Matches running processes against behavioural indicators: encoded/obfuscated "
        "PowerShell, download cradles, abuse of signed system binaries (LOLBins), credential "
        "dumping, reverse shells, and execution from temporary directories. Each indicator "
        "carries its own severity and ATT&CK mapping."
    )
    category = "execution"
    default_severity = Severity.HIGH
    mitre = techniques(
        "T1059.001", "T1027", "T1105", "T1218.005", "T1218.010", "T1218.011", "T1003", "T1003.001", "T1059.004"
    )
    default_params: ClassVar = {"disabled_indicators": [], "allow_exe_paths": []}
    false_positives = (
        "Software installers run from temp directories; some management tools use encoded "
        "PowerShell. Suppress by exe path for known-good tooling."
    )

    def evaluate(self, ctx: DetectionContext) -> list[Detection]:
        if not ctx.batch.processes:
            return []
        disabled = set(self.params["disabled_indicators"])
        allowed = {p.lower() for p in self.params["allow_exe_paths"]}
        # Fire when a matching process is first observed, not again on every snapshot it survives.
        still_running = ctx.history.previous_processes(ctx.endpoint.id)
        out: list[Detection] = []
        for proc in ctx.batch.processes:
            if proc.exe.lower() in allowed or (proc.pid, proc.cmdline) in still_running:
                continue
            for ind in INDICATORS:
                if ind.id in disabled:
                    continue
                value = getattr(proc, ind.field)
                if not value or not ind.pattern.search(value):
                    continue
                out.append(self._make(ctx, proc, ind))
        return out

    def _make(self, ctx: DetectionContext, proc: ProcessInfo, ind: ProcessIndicator) -> Detection:
        return self.detection(
            title=f"{ind.description}: {proc.name}",
            severity=ind.severity,
            explanation=(
                f"Process '{proc.name}' (PID {proc.pid}, user '{proc.username or 'unknown'}') "
                f"matched indicator '{ind.id}': {ind.description.lower()}. The match was on the "
                f"process {ind.field}."
            ),
            evidence=[
                {
                    "type": "process",
                    "indicator": ind.id,
                    "pid": proc.pid,
                    "ppid": proc.ppid,
                    "name": proc.name,
                    "exe": proc.exe,
                    "cmdline": proc.cmdline[:1000],
                    "username": proc.username,
                }
            ],
            dedup_key=f"{ind.id}:{proc.exe or proc.name}",
            mitre=techniques(*ind.mitre),
            attributes={"process_name": proc.name, "exe": proc.exe, "indicator": ind.id, "username": proc.username},
        )


class MasqueradingRule(Rule):
    id = "process.masquerading"
    name = "System binary name running from unexpected location"
    description = (
        "Flags processes named like core Windows binaries (svchost.exe, lsass.exe, ...) whose "
        "executable is outside the Windows system directories, and processes never seen "
        "before on the endpoint after its baseline learning period (informational)."
    )
    category = "defense_evasion"
    default_severity = Severity.HIGH
    mitre = techniques("T1036.005")
    default_params: ClassVar = {"report_new_processes": False}
    false_positives = "Very rare for the system-binary check. New-process reporting is noisy and off by default."

    def evaluate(self, ctx: DetectionContext) -> list[Detection]:
        if not ctx.batch.processes:
            return []
        out: list[Detection] = []
        known = ctx.history.known_processes(ctx.endpoint.id) if self.params["report_new_processes"] else set()
        still_running = ctx.history.previous_processes(ctx.endpoint.id)
        for proc in ctx.batch.processes:
            if (proc.pid, proc.cmdline) in still_running:
                continue
            name, exe = proc.name.lower(), proc.exe.lower()
            if (
                name in _SYSTEM_BINARIES
                and exe
                and not any(exe.startswith(d + "\\") and exe.count("\\") == d.count("\\") + 1 for d in _SYSTEM_DIRS)
            ):
                out.append(
                    self.detection(
                        title=f"Masquerading {proc.name} at {proc.exe}",
                        explanation=(
                            f"'{proc.name}' is a Windows system binary that should only run from "
                            f"the Windows directory, but PID {proc.pid} runs from '{proc.exe}'. "
                            "Malware often borrows trusted process names to blend in."
                        ),
                        evidence=[
                            {
                                "type": "process",
                                "pid": proc.pid,
                                "name": proc.name,
                                "exe": proc.exe,
                                "cmdline": proc.cmdline[:1000],
                                "username": proc.username,
                            }
                        ],
                        dedup_key=f"masq:{exe}",
                        attributes={"process_name": proc.name, "exe": proc.exe},
                    )
                )
            elif self.params["report_new_processes"] and not ctx.learning and (proc.name, proc.exe) not in known:
                out.append(
                    self.detection(
                        title=f"First execution of {proc.name}",
                        severity=Severity.INFO,
                        mitre=[],
                        explanation=f"'{proc.exe or proc.name}' has not been seen on this endpoint before.",
                        evidence=[
                            {
                                "type": "process",
                                "pid": proc.pid,
                                "name": proc.name,
                                "exe": proc.exe,
                                "username": proc.username,
                            }
                        ],
                        dedup_key=f"new:{proc.name}:{proc.exe}",
                        attributes={"process_name": proc.name, "exe": proc.exe},
                    )
                )
        return out
