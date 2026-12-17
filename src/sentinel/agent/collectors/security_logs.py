"""Security-relevant OS log collection, normalised into :class:`SecurityEvent`.

Linux: incrementally tails ``/var/log/auth.log`` (Debian/Ubuntu) or ``/var/log/secure``
(RHEL family) and tracks file offset + inode so rotation is handled.

Windows: queries the Security and System channels with ``wevtutil`` using an XPath filter
and remembers the last ``EventRecordID`` per channel. The Security channel requires the
agent to run elevated; without it, the collector reports a clear error instead of failing.
"""

from __future__ import annotations

import re
import shutil
import subprocess
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from defusedxml import ElementTree

from sentinel.common.schemas import SecurityEvent, SecurityEventType

ADMIN_GROUPS = {"sudo", "wheel", "admin", "administrators", "domain admins"}

# --------------------------------------------------------------------------- Linux

_LINUX_PATTERNS: list[tuple[re.Pattern[str], SecurityEventType]] = [
    (
        re.compile(r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>[\d.:a-fA-F]+)"),
        SecurityEventType.AUTH_FAILURE,
    ),
    (
        re.compile(r"authentication failure;.*?rhost=(?P<ip>[\d.:a-fA-F]*)\s+user=(?P<user>\S+)"),
        SecurityEventType.AUTH_FAILURE,
    ),
    (
        re.compile(r"Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>[\d.:a-fA-F]+)"),
        SecurityEventType.AUTH_SUCCESS,
    ),
    (re.compile(r"useradd\[\d+\]: new user: name=(?P<user>[^,\s]+)"), SecurityEventType.ACCOUNT_CREATED),
    (re.compile(r"userdel\[\d+\]: delete user '(?P<user>[^']+)'"), SecurityEventType.ACCOUNT_DELETED),
    (
        re.compile(r"usermod\[\d+\]: add '(?P<user>[^']+)' to group '(?P<group>[^']+)'"),
        SecurityEventType.ADMIN_GROUP_CHANGE,
    ),
    (
        re.compile(r"gpasswd\[\d+\]: user (?P<user>\S+) added by \S+ to group (?P<group>\S+)"),
        SecurityEventType.ADMIN_GROUP_CHANGE,
    ),
]

_SYSLOG_TS = re.compile(r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2}) (?P<time>\d{2}:\d{2}:\d{2})")
_ISO_TS = re.compile(r"^(?P<iso>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[+-]\d{2}:\d{2}|Z)?)")


def _parse_line_time(line: str, now: datetime) -> datetime:
    if m := _ISO_TS.match(line):
        parsed = datetime.fromisoformat(m.group("iso").replace("Z", "+00:00"))
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)
    if m := _SYSLOG_TS.match(line):
        # Classic syslog has no year or zone; assume current year and UTC (documented limit).
        parsed = datetime.strptime(  # noqa: DTZ007 - zone applied immediately below
            f"{now.year} {m.group('mon')} {m.group('day')} {m.group('time')}", "%Y %b %d %H:%M:%S"
        ).replace(tzinfo=UTC)
        if parsed > now:  # log line from last December read in January
            parsed = parsed.replace(year=now.year - 1)
        return parsed
    return now


def parse_linux_auth_lines(
    lines: Iterable[str], source: str, now: datetime | None = None
) -> list[SecurityEvent]:
    now = now or datetime.now(UTC)
    events: list[SecurityEvent] = []
    for line in lines:
        for pattern, event_type in _LINUX_PATTERNS:
            match = pattern.search(line)
            if not match:
                continue
            groups = match.groupdict()
            if event_type is SecurityEventType.ADMIN_GROUP_CHANGE and (
                groups.get("group", "").lower() not in ADMIN_GROUPS
            ):
                break  # ordinary group membership change: not security relevant
            raw = {"group": groups["group"]} if groups.get("group") else {}
            events.append(
                SecurityEvent(
                    event_type=event_type,
                    occurred_at=_parse_line_time(line, now),
                    source=source,
                    username=(groups.get("user") or "")[:256],
                    source_ip=(groups.get("ip") or "")[:256],
                    message=line.strip()[:4096],
                    raw=raw,
                )
            )
            break
    return events


@dataclass
class FileCursor:
    inode: int
    offset: int


class LinuxAuthLogReader:
    CANDIDATES = (Path("/var/log/auth.log"), Path("/var/log/secure"))
    FIRST_READ_BYTES = 64 * 1024

    def __init__(self, state: dict[str, Any], paths: Iterable[Path] | None = None) -> None:
        self._state = state.setdefault("linux_auth", {})
        self._paths = list(paths) if paths is not None else list(self.CANDIDATES)

    def read(self) -> tuple[list[SecurityEvent], list[str]]:
        events: list[SecurityEvent] = []
        errors: list[str] = []
        for path in self._paths:
            if not path.exists():
                continue
            try:
                events.extend(self._read_file(path))
            except PermissionError:
                errors.append(f"security_logs: no read permission for {path} (add agent to 'adm')")
        return events, errors

    def _read_file(self, path: Path) -> list[SecurityEvent]:
        stat = path.stat()
        cursor_raw = self._state.get(str(path))
        if cursor_raw and cursor_raw["inode"] == stat.st_ino and cursor_raw["offset"] <= stat.st_size:
            offset = cursor_raw["offset"]
        elif cursor_raw:
            offset = 0  # rotated or truncated
        else:
            offset = max(stat.st_size - self.FIRST_READ_BYTES, 0)
        with path.open("r", encoding="utf-8", errors="replace") as fh:
            fh.seek(offset)
            if offset and not cursor_raw:
                fh.readline()  # discard partial first line
            data = fh.read()
            new_offset = fh.tell()
        self._state[str(path)] = {"inode": stat.st_ino, "offset": new_offset}
        return parse_linux_auth_lines(data.splitlines(), source=f"linux:{path}")


# --------------------------------------------------------------------------- Windows

WINDOWS_EVENT_MAP: dict[int, SecurityEventType] = {
    4625: SecurityEventType.AUTH_FAILURE,
    4624: SecurityEventType.AUTH_SUCCESS,
    4720: SecurityEventType.ACCOUNT_CREATED,
    4726: SecurityEventType.ACCOUNT_DELETED,
    4728: SecurityEventType.ADMIN_GROUP_CHANGE,  # member added to global security group
    4732: SecurityEventType.ADMIN_GROUP_CHANGE,  # member added to local security group
    4756: SecurityEventType.ADMIN_GROUP_CHANGE,  # member added to universal security group
    4672: SecurityEventType.PRIVILEGE_ESCALATION,  # special privileges assigned to new logon
    1102: SecurityEventType.AUDIT_LOG_CLEARED,
    7036: SecurityEventType.SERVICE_STOPPED,  # System channel; filtered to "stopped" below
}
_CHANNEL_IDS = {
    "Security": [4625, 4624, 4720, 4726, 4728, 4732, 4756, 1102],
    "System": [7036],
}
_NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
# Interactive/network/RDP logons only; service and batch logons are noise for brute force.
_INTERESTING_LOGON_TYPES = {"2", "3", "10"}


def parse_windows_events_xml(xml_text: str, channel: str) -> tuple[list[SecurityEvent], int]:
    """Parse concatenated ``<Event>`` elements from ``wevtutil /f:xml``.

    Returns the events and the highest EventRecordID seen.
    """
    root = ElementTree.fromstring(f"<Events>{xml_text}</Events>")
    events: list[SecurityEvent] = []
    max_record = 0
    for ev in root.findall("e:Event", _NS):
        system = ev.find("e:System", _NS)
        if system is None:
            continue
        event_id = int(system.findtext("e:EventID", default="0", namespaces=_NS))
        record_id = int(system.findtext("e:EventRecordID", default="0", namespaces=_NS))
        max_record = max(max_record, record_id)
        created_el = system.find("e:TimeCreated", _NS)
        created_raw = created_el.get("SystemTime", "") if created_el is not None else ""
        try:
            occurred = datetime.fromisoformat(created_raw.replace("Z", "+00:00"))
        except ValueError:
            occurred = datetime.now(UTC)
        if occurred.tzinfo is None:
            occurred = occurred.replace(tzinfo=UTC)
        data = {
            (d.get("Name") or f"param{i}"): (d.text or "")[:512]
            for i, d in enumerate(ev.findall("e:EventData/e:Data", _NS))
        }
        event_type = WINDOWS_EVENT_MAP.get(event_id)
        if event_type is None:
            continue
        if event_id == 4624 and data.get("LogonType") not in _INTERESTING_LOGON_TYPES:
            continue
        if event_id in (4728, 4732, 4756) and data.get("TargetUserName", "").lower() not in (
            ADMIN_GROUPS
        ):
            continue
        if event_id == 7036 and "stopped" not in data.get("param2", "").lower():
            continue
        username = data.get("TargetUserName") or data.get("SubjectUserName") or ""
        if event_id in (4728, 4732, 4756):
            username = data.get("MemberName") or data.get("MemberSid") or username
        raw = {k: v for k, v in list(data.items())[:30]}
        raw["EventID"] = str(event_id)
        message = f"{channel} event {event_id}"
        if event_id == 7036:
            message = f"Service '{data.get('param1', '')}' entered the stopped state"
            username = ""
        events.append(
            SecurityEvent(
                event_type=event_type,
                occurred_at=occurred,
                source=f"windows:{channel}:{event_id}",
                username=username[:256],
                source_ip=(data.get("IpAddress") or "").replace("-", "")[:256],
                message=message,
                raw=raw,
            )
        )
    return events, max_record


class WindowsEventLogReader:
    MAX_EVENTS = 200

    def __init__(self, state: dict[str, Any]) -> None:
        self._state = state.setdefault("windows_eventlog", {})

    def read(self) -> tuple[list[SecurityEvent], list[str]]:
        wevtutil = shutil.which("wevtutil")
        if not wevtutil:
            return [], ["security_logs: wevtutil not found"]
        events: list[SecurityEvent] = []
        errors: list[str] = []
        for channel, ids in _CHANNEL_IDS.items():
            last = int(self._state.get(channel, 0))
            id_filter = " or ".join(f"EventID={i}" for i in ids)
            # First run: only the last hour, so we don't replay months of history.
            window = f"EventRecordID > {last}" if last else "TimeCreated[timediff(@SystemTime) <= 3600000]"
            query = f"*[System[({id_filter}) and {window}]]"
            proc = subprocess.run(  # noqa: S603 - fixed binary, argv list, no shell
                [wevtutil, "qe", channel, f"/q:{query}", "/f:xml", f"/c:{self.MAX_EVENTS}"],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            if proc.returncode != 0:
                if "denied" in (proc.stderr or "").lower():
                    errors.append(f"security_logs: {channel} channel requires an elevated agent")
                else:
                    errors.append(f"security_logs: wevtutil {channel} exit {proc.returncode}")
                continue
            parsed, max_record = parse_windows_events_xml(proc.stdout, channel)
            events.extend(parsed)
            if max_record:
                self._state[channel] = max(max_record, last)
        return events, errors


def collect_security_events(
    os_family: str, state: dict[str, Any]
) -> tuple[list[SecurityEvent], list[str]]:
    if os_family == "windows":
        return WindowsEventLogReader(state).read()
    if os_family == "linux":
        return LinuxAuthLogReader(state).read()
    return [], []
