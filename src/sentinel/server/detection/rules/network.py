"""Network rules. All comparisons are against the endpoint's own learned baseline."""

from __future__ import annotations

import ipaddress
from collections import defaultdict
from typing import ClassVar

from sentinel.server.detection.base import Detection, DetectionContext, Rule
from sentinel.server.detection.mitre import techniques
from sentinel.server.models import Severity


def _is_loopback(address: str) -> bool:
    try:
        return ipaddress.ip_address(address).is_loopback
    except ValueError:
        return False


def _is_public(address: str) -> bool:
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    return ip.is_global


class UnexpectedListenerRule(Rule):
    id = "network.unexpected_listener"
    name = "Unexpected listening service"
    description = (
        "After an endpoint's baseline learning window, any new listening socket that is not "
        "in the baseline or the allow-list raises an alert. Loopback-only listeners and the "
        "OS ephemeral range are ignored by default. Exposed listeners (0.0.0.0/::) are rated "
        "higher than ones bound to a specific interface."
    )
    category = "network"
    default_severity = Severity.MEDIUM
    mitre = []  # a new listener has no single ATT&CK technique; see docs/DETECTION_RULES.md
    default_params: ClassVar = {
        "allowed_ports": [],
        "ignore_loopback": True,
        "ignore_ports_from": 49152,
        "high_risk_ports": [23, 4444, 5555, 1337, 31337, 6666, 6667, 8888, 9999],
    }
    false_positives = "New software installs, developer tools, updates. Approve the port into the baseline."

    def evaluate(self, ctx: DetectionContext) -> list[Detection]:
        if ctx.batch.listening is None or ctx.learning:
            return []
        baseline = ctx.history.listening_baseline(ctx.endpoint.id)
        allowed = {int(p) for p in self.params["allowed_ports"]}
        risky = {int(p) for p in self.params["high_risk_ports"]}
        out: list[Detection] = []
        for lp in ctx.batch.listening:
            if (lp.protocol.value, lp.port) in baseline or lp.port in allowed:
                continue
            if self.params["ignore_loopback"] and _is_loopback(lp.address):
                continue
            if lp.port >= self.params["ignore_ports_from"] and lp.port not in risky:
                continue
            exposed = lp.address in ("0.0.0.0", "::", "*")  # noqa: S104 - comparison, not binding
            severity = Severity.HIGH if (lp.port in risky or exposed) else self.severity
            if lp.port in risky:
                severity = Severity.HIGH
            reason = (
                f"{lp.protocol.value.upper()} port {lp.port} started listening on {lp.address} "
                f"(process '{lp.process_name or 'unknown'}', PID {lp.pid}). It was not in this "
                "endpoint's baseline of listening services."
            )
            if exposed:
                reason += " It is bound to all interfaces, so it is reachable from the network."
            if lp.port in risky:
                reason += f" Port {lp.port} is commonly used by backdoors/remote shells."
            out.append(
                self.detection(
                    title=f"New listening port {lp.protocol.value}/{lp.port} ({lp.process_name or 'unknown'})",
                    severity=severity,
                    explanation=reason,
                    evidence=[
                        {
                            "type": "listening_port",
                            "protocol": lp.protocol.value,
                            "address": lp.address,
                            "port": lp.port,
                            "pid": lp.pid,
                            "process_name": lp.process_name,
                        }
                    ],
                    dedup_key=f"{lp.protocol.value}:{lp.port}",
                    attributes={"port": str(lp.port), "process_name": lp.process_name},
                )
            )
        return out


class SuspiciousConnectionRule(Rule):
    id = "network.suspicious_connection"
    name = "Abnormal network connection pattern"
    description = (
        "Three checks on the local socket table: (1) established connections to remote ports "
        "commonly used for C2/remote shells; (2) one process connected to an unusually large "
        "number of distinct hosts (scanning/fan-out); (3) a burst of public destinations never "
        "seen before by this endpoint."
    )
    category = "network"
    default_severity = Severity.MEDIUM
    mitre = techniques("T1571", "T1046")
    default_params: ClassVar = {
        "suspicious_remote_ports": [4444, 1337, 31337, 6667, 5555, 9001],
        "fanout_threshold": 50,
        "new_destination_threshold": 25,
    }
    false_positives = "Browsers and P2P software create fan-out; IRC clients use 6667. Suppress by process_name."

    def evaluate(self, ctx: DetectionContext) -> list[Detection]:
        conns = ctx.batch.connections
        if not conns:
            return []
        out: list[Detection] = []
        ports = {int(p) for p in self.params["suspicious_remote_ports"]}
        for c in conns:
            if c.remote_address and c.remote_port in ports and not _is_loopback(c.remote_address):
                out.append(
                    self.detection(
                        title=f"Connection to {c.remote_address}:{c.remote_port} by {c.process_name or 'unknown'}",
                        severity=Severity.HIGH,
                        explanation=(
                            f"'{c.process_name or 'unknown'}' (PID {c.pid}) has a {c.status or c.protocol.value} "
                            f"connection to {c.remote_address}:{c.remote_port}. Port {c.remote_port} is a "
                            "well-known default for remote-access tools and C2 frameworks."
                        ),
                        evidence=[c.model_dump(mode="json") | {"type": "connection"}],
                        dedup_key=f"port:{c.remote_address}:{c.remote_port}",
                        mitre=techniques("T1571"),
                        attributes={
                            "process_name": c.process_name,
                            "remote_address": c.remote_address,
                            "port": str(c.remote_port),
                        },
                    )
                )

        per_process: dict[str, set[str]] = defaultdict(set)
        for c in conns:
            if c.remote_address and not _is_loopback(c.remote_address):
                per_process[c.process_name or f"pid:{c.pid}"].add(c.remote_address)
        for proc, hosts in per_process.items():
            if len(hosts) >= self.params["fanout_threshold"]:
                out.append(
                    self.detection(
                        title=f"{proc} connected to {len(hosts)} distinct hosts",
                        explanation=(
                            f"'{proc}' holds connections to {len(hosts)} different remote hosts at once "
                            f"(threshold {self.params['fanout_threshold']}). Rapid fan-out is typical of "
                            "network scanning or worm-like propagation."
                        ),
                        evidence=[
                            {
                                "type": "fanout",
                                "process_name": proc,
                                "distinct_hosts": len(hosts),
                                "sample": sorted(hosts)[:25],
                            }
                        ],
                        dedup_key=f"fanout:{proc}",
                        mitre=techniques("T1046"),
                        attributes={"process_name": proc},
                    )
                )

        if not ctx.learning:
            known = ctx.history.known_peers(ctx.endpoint.id)
            new_dests = sorted(
                {(c.remote_address, c.remote_port) for c in conns if _is_public(c.remote_address)} - known
            )
            if len(new_dests) >= self.params["new_destination_threshold"]:
                out.append(
                    self.detection(
                        title=f"{len(new_dests)} new public destinations in one interval",
                        severity=Severity.LOW,
                        mitre=[],
                        explanation=(
                            f"This endpoint contacted {len(new_dests)} public IP:port pairs it had never "
                            "contacted before in a single collection interval. This deviates from its "
                            "connection baseline and may indicate beaconing, exfiltration or new software."
                        ),
                        evidence=[{"type": "new_destinations", "sample": [f"{a}:{p}" for a, p in new_dests[:25]]}],
                        dedup_key="new_destinations",
                        attributes={},
                    )
                )
        return out
