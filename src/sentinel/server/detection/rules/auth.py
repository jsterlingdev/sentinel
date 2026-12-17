"""Authentication and account rules."""

from __future__ import annotations

from collections import defaultdict
from datetime import timedelta
from typing import ClassVar

from sentinel.common.schemas import SecurityEventType
from sentinel.server.detection.base import Detection, DetectionContext, EventView, Rule
from sentinel.server.detection.mitre import techniques
from sentinel.server.models import Severity


class BruteForceRule(Rule):
    id = "auth.brute_force"
    name = "Repeated failed authentication"
    description = (
        "Counts failed logons per source (remote IP, or username for local attempts) in a "
        "sliding window. Escalates to critical when the same source then logs on "
        "successfully, which suggests the guessing worked. Many distinct usernames from one "
        "source is classified as password spraying."
    )
    category = "authentication"
    default_severity = Severity.HIGH
    mitre = techniques("T1110", "T1110.001", "T1110.003", "T1078")
    default_params: ClassVar = {
        "threshold": 5,
        "window_minutes": 5,
        "spray_distinct_users": 5,
        "success_lookahead_minutes": 15,
    }
    false_positives = (
        "Users who forgot a changed password, service accounts with stale credentials, "
        "vulnerability scanners. Suppress by source_ip for known scanners."
    )

    def evaluate(self, ctx: DetectionContext) -> list[Detection]:
        fresh_failures = [e for e in ctx.batch.security_events if e.event_type is SecurityEventType.AUTH_FAILURE]
        fresh_success = [e for e in ctx.batch.security_events if e.event_type is SecurityEventType.AUTH_SUCCESS]
        if not fresh_failures and not fresh_success:
            return []  # nothing new this cycle; avoid re-alerting on old history

        window = timedelta(minutes=self.params["window_minutes"])
        lookback = window + timedelta(minutes=self.params["success_lookahead_minutes"])
        history = ctx.history.events_since(
            ctx.endpoint.id,
            {SecurityEventType.AUTH_FAILURE.value, SecurityEventType.AUTH_SUCCESS.value},
            ctx.now - lookback,
        )
        failures: dict[str, list[EventView]] = defaultdict(list)
        successes: dict[str, list[EventView]] = defaultdict(list)
        for ev in history:
            key = ev.source_ip or f"user:{ev.username}"
            (failures if ev.event_type == SecurityEventType.AUTH_FAILURE.value else successes)[key].append(ev)

        detections: list[Detection] = []
        for source, fails in failures.items():
            fails.sort(key=lambda e: e.occurred_at)
            in_window = [f for f in fails if f.occurred_at >= ctx.now - window]
            if len(in_window) < self.params["threshold"]:
                continue
            users = sorted({f.username for f in in_window if f.username})
            last_fail = in_window[-1].occurred_at
            later_success = [s for s in successes.get(source, []) if s.occurred_at >= in_window[0].occurred_at]
            spraying = len(users) >= self.params["spray_distinct_users"]
            mitre_ids = ["T1110", "T1110.003" if spraying else "T1110.001"]
            severity = self.severity
            title = f"{len(in_window)} failed logons from {source}"
            reason = (
                f"{len(in_window)} failed authentication attempts from {source} within "
                f"{self.params['window_minutes']} minutes (threshold {self.params['threshold']})."
            )
            if spraying:
                reason += f" Attempts targeted {len(users)} different accounts (password spraying pattern)."
            if later_success:
                severity = Severity.CRITICAL
                mitre_ids.append("T1078")
                ok = later_success[-1]
                title = f"Successful logon after brute force from {source}"
                reason += (
                    f" A successful logon for '{ok.username}' from the same source followed at "
                    f"{ok.occurred_at.isoformat()}, so the credentials may be compromised."
                )
            evidence = [
                {
                    "type": "auth_failure",
                    "at": f.occurred_at.isoformat(),
                    "username": f.username,
                    "source_ip": f.source_ip,
                    "message": f.message[:300],
                }
                for f in in_window[-10:]
            ]
            evidence += [
                {
                    "type": "auth_success",
                    "at": s.occurred_at.isoformat(),
                    "username": s.username,
                    "source_ip": s.source_ip,
                }
                for s in later_success[-3:]
            ]
            detections.append(
                self.detection(
                    title=title,
                    severity=severity,
                    explanation=reason,
                    evidence=[
                        {
                            "summary": {
                                "failures": len(in_window),
                                "accounts": users[:20],
                                "last_failure": last_fail.isoformat(),
                            }
                        },
                        *evidence,
                    ],
                    dedup_key=f"{source}:{'success' if later_success else 'fail'}",
                    mitre=techniques(*mitre_ids),
                    attributes={"source_ip": source, "username": users[0] if len(users) == 1 else ""},
                )
            )
        return detections


class AccountChangeRule(Rule):
    id = "account.admin_change"
    name = "Account created, deleted or added to an admin group"
    description = (
        "Raises on local account creation, deletion, and additions to privileged groups "
        "(Administrators, sudo, wheel). These are rare on servers and common in persistence."
    )
    category = "identity"
    default_severity = Severity.HIGH
    mitre = techniques("T1136.001", "T1098", "T1531")
    default_params: ClassVar = {"ignore_accounts": []}
    false_positives = "Planned administration or provisioning; suppress by username for automation accounts."

    _MAP: ClassVar = {
        SecurityEventType.ACCOUNT_CREATED: (Severity.MEDIUM, "T1136.001", "Local account created"),
        SecurityEventType.ADMIN_GROUP_CHANGE: (Severity.HIGH, "T1098", "Account added to privileged group"),
        SecurityEventType.ACCOUNT_DELETED: (Severity.LOW, "T1531", "Local account deleted"),
    }

    def evaluate(self, ctx: DetectionContext) -> list[Detection]:
        ignored = {a.lower() for a in self.params["ignore_accounts"]}
        detections: list[Detection] = []
        for ev in ctx.batch.security_events:
            if ev.event_type not in self._MAP or ev.username.lower() in ignored:
                continue
            severity, technique, label = self._MAP[ev.event_type]
            if self.severity.rank > Severity.HIGH.rank:  # analyst raised the rule severity
                severity = self.severity
            group = ev.raw.get("group") or ev.raw.get("TargetUserName", "")
            target = f"'{ev.username}'" + (f" -> group '{group}'" if group else "")
            detections.append(
                self.detection(
                    title=f"{label}: {ev.username}",
                    severity=severity,
                    explanation=(
                        f"{label} {target} on {ctx.endpoint.hostname} at "
                        f"{ev.occurred_at.isoformat()} (source {ev.source}). Unexpected account "
                        "and privilege changes are a common persistence technique."
                    ),
                    evidence=[
                        {
                            "type": ev.event_type.value,
                            "at": ev.occurred_at.isoformat(),
                            "username": ev.username,
                            "group": group,
                            "source": ev.source,
                            "message": ev.message[:500],
                        }
                    ],
                    dedup_key=f"{ev.event_type.value}:{ev.username}:{group}",
                    mitre=techniques(technique),
                    attributes={"username": ev.username, "event_type": ev.event_type.value},
                )
            )
        return detections


class AuditLogClearedRule(Rule):
    id = "defense.audit_log_cleared"
    name = "Security audit log cleared"
    description = "The OS reported that its security audit log was cleared (Windows event 1102)."
    category = "defense_evasion"
    default_severity = Severity.CRITICAL
    mitre = techniques("T1070.001", "T1070.002")
    false_positives = "Rare. Occasionally done during re-imaging or by misguided disk cleanup."

    def evaluate(self, ctx: DetectionContext) -> list[Detection]:
        out: list[Detection] = []
        for ev in ctx.batch.security_events:
            if ev.event_type is not SecurityEventType.AUDIT_LOG_CLEARED:
                continue
            tech = "T1070.001" if ctx.endpoint.os_family == "windows" else "T1070.002"
            out.append(
                self.detection(
                    title=f"Audit log cleared on {ctx.endpoint.hostname}",
                    explanation=(
                        f"The security log was cleared at {ev.occurred_at.isoformat()}"
                        + (f" by '{ev.username}'" if ev.username else "")
                        + ". Attackers clear logs to remove evidence of earlier activity."
                    ),
                    evidence=[
                        {
                            "type": "audit_log_cleared",
                            "at": ev.occurred_at.isoformat(),
                            "username": ev.username,
                            "source": ev.source,
                        }
                    ],
                    dedup_key=ev.occurred_at.isoformat(),
                    mitre=techniques(tech),
                    attributes={"username": ev.username},
                )
            )
        return out
