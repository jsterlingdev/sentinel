"""File integrity, defence-impairment and resource rules."""

from __future__ import annotations

import fnmatch
import statistics
from typing import ClassVar

from sentinel.common.schemas import FimChangeType, SecurityEventType
from sentinel.server.detection.base import Detection, DetectionContext, Rule
from sentinel.server.detection.mitre import techniques
from sentinel.server.models import Severity


class FileIntegrityRule(Rule):
    id = "fim.change"
    name = "Monitored file created, modified or deleted"
    description = (
        "Every change reported by the agent's SHA-256 file integrity monitor raises an alert, "
        "because only explicitly sensitive directories are monitored. Files matching the "
        "critical patterns (credential stores, sudoers, SSH keys, hosts file) are rated high."
    )
    category = "integrity"
    default_severity = Severity.MEDIUM
    mitre = techniques("T1565.001", "T1070.004")
    default_params: ClassVar = {
        "critical_patterns": [
            "*/etc/passwd",
            "*/etc/shadow",
            "*/etc/sudoers",
            "*/etc/sudoers.d/*",
            "*/etc/hosts",
            "*/.ssh/authorized_keys",
            "*/etc/crontab",
            "*\\drivers\\etc\\hosts",
            "*/etc/ssh/sshd_config",
        ],
        "ignore_patterns": [],
    }
    false_positives = "Package updates and configuration management runs. Suppress by path, or schedule maintenance."

    def evaluate(self, ctx: DetectionContext) -> list[Detection]:
        out: list[Detection] = []
        critical = self.params["critical_patterns"]
        ignored = self.params["ignore_patterns"]
        for ch in ctx.batch.fim_changes:
            norm = ch.path.replace("\\", "/").lower()
            if any(fnmatch.fnmatch(norm, p.replace("\\", "/").lower()) for p in ignored):
                continue
            is_critical = any(fnmatch.fnmatch(norm, p.replace("\\", "/").lower()) for p in critical)
            if ch.change_type is FimChangeType.DELETED:
                mitre, verb = techniques("T1070.004"), "deleted"
            else:
                mitre, verb = techniques("T1565.001"), ch.change_type.value
            severity = Severity.HIGH if is_critical else self.severity
            if ch.change_type is FimChangeType.CREATED and not is_critical:
                severity = Severity.LOW
            detail = ""
            if ch.change_type is FimChangeType.MODIFIED:
                detail = f" SHA-256 changed from {ch.old_sha256[:12] if ch.old_sha256 else '?'}… to {ch.new_sha256[:12] if ch.new_sha256 else '?'}…."
            out.append(
                self.detection(
                    title=f"File {verb}: {ch.path}",
                    severity=severity,
                    explanation=(
                        f"File integrity monitoring detected that '{ch.path}' was {verb} "
                        f"(detected {ch.detected_at.isoformat()}).{detail}"
                        + (" This path is on the critical-file list." if is_critical else "")
                    ),
                    evidence=[{"type": "fim", **ch.model_dump(mode="json")}],
                    dedup_key=f"{ch.path}",
                    mitre=mitre,
                    attributes={"path": ch.path, "change_type": ch.change_type.value},
                )
            )
        return out


FIREWALL_SERVICES = {"mpssvc", "ufw", "firewalld", "iptables", "nftables"}


class SecurityServiceDisabledRule(Rule):
    id = "defense.security_service_stopped"
    name = "Security service stopped or disabled"
    description = (
        "Compares the state of watched security services (antivirus/EDR, firewall, audit, "
        "event logging) with the previous snapshot. A transition from running to stopped, or "
        "an OS 'service stopped' event for a watched service, raises an alert."
    )
    category = "defense_evasion"
    default_severity = Severity.HIGH
    mitre = techniques("T1562.001", "T1562.004")
    default_params: ClassVar = {
        "watched_services": [
            "WinDefend",
            "Sense",
            "MpsSvc",
            "EventLog",
            "wscsvc",
            "SecurityHealthService",
            "auditd",
            "apparmor",
            "firewalld",
            "ufw",
            "falcon-sensor",
            "clamav-daemon",
            "rsyslog",
            "systemd-journald",
        ]
    }
    false_positives = "Maintenance windows and AV product migrations."

    def evaluate(self, ctx: DetectionContext) -> list[Detection]:
        watched = {s.lower(): s for s in self.params["watched_services"]}
        stopped: dict[str, str] = {}
        if ctx.batch.services is not None:
            previous = {k.lower(): v for k, v in ctx.history.previous_service_states(ctx.endpoint.id).items()}
            for svc in ctx.batch.services:
                key = svc.name.lower()
                if key in watched and svc.status != "running" and previous.get(key) == "running":
                    stopped[key] = f"state changed running -> {svc.status} between snapshots"
        for ev in ctx.batch.security_events:
            if ev.event_type is SecurityEventType.SERVICE_STOPPED:
                name = ev.raw.get("param1", "")
                for key, original in watched.items():
                    if name.lower() in (key, original.lower()) or original.lower() in ev.message.lower():
                        stopped.setdefault(key, f"OS reported the service stopped at {ev.occurred_at.isoformat()}")
        out: list[Detection] = []
        for key, why in stopped.items():
            name = watched[key]
            tech = "T1562.004" if key in FIREWALL_SERVICES else "T1562.001"
            out.append(
                self.detection(
                    title=f"Security service stopped: {name}",
                    explanation=(
                        f"Watched security service '{name}' stopped on {ctx.endpoint.hostname} ({why}). "
                        "Disabling security tooling is a common step before further malicious activity."
                    ),
                    evidence=[{"type": "service", "service": name, "detail": why}],
                    dedup_key=key,
                    mitre=techniques(tech),
                    attributes={"service": name},
                )
            )
        return out


class ResourceAnomalyRule(Rule):
    id = "resource.anomaly"
    name = "Resource utilisation anomaly"
    description = (
        "Sustained CPU saturation (every one of the last N samples above a threshold) and "
        "statistical CPU spikes (z-score against the endpoint's recent history) are flagged as "
        "possible resource hijacking such as cryptomining. Memory and disk exhaustion are "
        "reported as low-severity operational alerts with no ATT&CK mapping."
    )
    category = "availability"
    default_severity = Severity.MEDIUM
    mitre = techniques("T1496")
    default_params: ClassVar = {
        "cpu_sustained_percent": 90.0,
        "cpu_sustained_samples": 5,
        "zscore_threshold": 3.5,
        "zscore_min_samples": 20,
        "memory_percent": 95.0,
        "disk_percent": 92.0,
    }
    false_positives = "Builds, backups, patching, batch jobs. Tune thresholds per environment."

    def evaluate(self, ctx: DetectionContext) -> list[Detection]:
        m = ctx.batch.metrics
        if m is None:
            return []
        out: list[Detection] = []
        history = ctx.history.recent_metrics(ctx.endpoint.id, 60)
        n = int(self.params["cpu_sustained_samples"])
        window = [h.cpu_percent for h in history[: n - 1]] + [m.cpu_percent]
        if len(window) >= n and min(window) >= self.params["cpu_sustained_percent"]:
            out.append(
                self.detection(
                    title=f"Sustained CPU saturation ({m.cpu_percent:.0f}%)",
                    explanation=(
                        f"CPU stayed at or above {self.params['cpu_sustained_percent']:.0f}% for the "
                        f"last {n} samples ({', '.join(f'{v:.0f}' for v in window)}). Sustained "
                        "saturation can indicate cryptomining (resource hijacking) or a runaway process."
                    ),
                    evidence=[{"type": "metrics", "cpu_samples": window}],
                    dedup_key="cpu_sustained",
                    attributes={"metric": "cpu"},
                )
            )
        else:
            baseline = [h.cpu_percent for h in history]
            if len(baseline) >= self.params["zscore_min_samples"]:
                mean = statistics.fmean(baseline)
                stdev = statistics.pstdev(baseline) or 1.0
                z = (m.cpu_percent - mean) / stdev
                if z >= self.params["zscore_threshold"] and m.cpu_percent >= 50:
                    out.append(
                        self.detection(
                            title=f"CPU spike {m.cpu_percent:.0f}% (z={z:.1f})",
                            severity=Severity.LOW,
                            explanation=(
                                f"CPU {m.cpu_percent:.0f}% is {z:.1f} standard deviations above this "
                                f"endpoint's recent mean of {mean:.0f}% (n={len(baseline)})."
                            ),
                            evidence=[
                                {
                                    "type": "metrics",
                                    "cpu": m.cpu_percent,
                                    "mean": round(mean, 1),
                                    "stdev": round(stdev, 1),
                                    "zscore": round(z, 2),
                                }
                            ],
                            dedup_key="cpu_spike",
                            attributes={"metric": "cpu"},
                        )
                    )
        if m.memory_percent >= self.params["memory_percent"]:
            out.append(
                self.detection(
                    title=f"Memory exhaustion ({m.memory_percent:.0f}%)",
                    severity=Severity.LOW,
                    mitre=[],
                    explanation=f"Memory usage is {m.memory_percent:.0f}% (threshold {self.params['memory_percent']:.0f}%).",
                    evidence=[{"type": "metrics", "memory_percent": m.memory_percent}],
                    dedup_key="memory",
                    attributes={"metric": "memory"},
                )
            )
        for disk in m.disks:
            if disk.percent >= self.params["disk_percent"]:
                out.append(
                    self.detection(
                        title=f"Disk {disk.mountpoint} {disk.percent:.0f}% full",
                        severity=Severity.LOW,
                        mitre=[],
                        explanation=(
                            f"Volume {disk.mountpoint} is {disk.percent:.0f}% full. A full disk can stop "
                            "logging and services, which also blinds monitoring."
                        ),
                        evidence=[{"type": "disk", **disk.model_dump()}],
                        dedup_key=f"disk:{disk.mountpoint}",
                        attributes={"metric": "disk", "path": disk.mountpoint},
                    )
                )
        return out


class EndpointOfflineRule(Rule):
    """Evaluated by the scheduled health check, not at ingest (there is no batch to inspect
    when an endpoint goes silent). Declared here so it is configurable like any other rule."""

    id = "availability.endpoint_offline"
    name = "Endpoint stopped reporting"
    description = (
        "An enrolled endpoint has not uploaded telemetry for longer than the offline "
        "threshold. Could be a shutdown or network outage, or the agent being killed."
    )
    category = "availability"
    default_severity = Severity.MEDIUM
    mitre = []
    default_params: ClassVar = {"offline_after_seconds": 300}
    false_positives = "Planned reboots, laptops going to sleep."
    evaluated_on = "schedule"

    def evaluate(self, ctx: DetectionContext) -> list[Detection]:
        return []
