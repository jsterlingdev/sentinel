"""The subset of MITRE ATT&CK (Enterprise) techniques Sentinel's rules reference.

Only techniques a rule can genuinely provide evidence for are listed. Rules that detect
operational conditions (e.g. disk nearly full) or behaviours without a precise technique
(an unexpected listening port) are deliberately left unmapped rather than force-fitted.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Technique:
    id: str
    name: str
    tactic: str

    @property
    def url(self) -> str:
        return "https://attack.mitre.org/techniques/" + self.id.replace(".", "/") + "/"

    def as_dict(self) -> dict[str, str]:
        return {"id": self.id, "name": self.name, "tactic": self.tactic, "url": self.url}


_T = Technique
CATALOG: dict[str, Technique] = {
    t.id: t
    for t in [
        _T("T1110", "Brute Force", "Credential Access"),
        _T("T1110.001", "Brute Force: Password Guessing", "Credential Access"),
        _T("T1110.003", "Brute Force: Password Spraying", "Credential Access"),
        _T("T1078", "Valid Accounts", "Initial Access, Persistence, Privilege Escalation, Defense Evasion"),
        _T("T1136.001", "Create Account: Local Account", "Persistence"),
        _T("T1098", "Account Manipulation", "Persistence, Privilege Escalation"),
        _T("T1531", "Account Access Removal", "Impact"),
        _T("T1059.001", "Command and Scripting Interpreter: PowerShell", "Execution"),
        _T("T1027", "Obfuscated Files or Information", "Defense Evasion"),
        _T("T1105", "Ingress Tool Transfer", "Command and Control"),
        _T("T1003", "OS Credential Dumping", "Credential Access"),
        _T("T1003.001", "OS Credential Dumping: LSASS Memory", "Credential Access"),
        _T("T1218.005", "System Binary Proxy Execution: Mshta", "Defense Evasion"),
        _T("T1218.010", "System Binary Proxy Execution: Regsvr32", "Defense Evasion"),
        _T("T1218.011", "System Binary Proxy Execution: Rundll32", "Defense Evasion"),
        _T("T1036.005", "Masquerading: Match Legitimate Name or Location", "Defense Evasion"),
        _T("T1059.004", "Command and Scripting Interpreter: Unix Shell", "Execution"),
        _T("T1571", "Non-Standard Port", "Command and Control"),
        _T("T1046", "Network Service Discovery", "Discovery"),
        _T("T1562.001", "Impair Defenses: Disable or Modify Tools", "Defense Evasion"),
        _T("T1562.004", "Impair Defenses: Disable or Modify System Firewall", "Defense Evasion"),
        _T("T1070.001", "Indicator Removal: Clear Windows Event Logs", "Defense Evasion"),
        _T("T1070.002", "Indicator Removal: Clear Linux or Mac System Logs", "Defense Evasion"),
        _T("T1070.004", "Indicator Removal: File Deletion", "Defense Evasion"),
        _T("T1565.001", "Data Manipulation: Stored Data Manipulation", "Impact"),
        _T("T1496", "Resource Hijacking", "Impact"),
    ]
}


def techniques(*ids: str) -> list[Technique]:
    return [CATALOG[i] for i in ids]
