"""Agent-side tests: FIM, log parsers, collectors, config and upload client."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path

import httpx
import pytest

from sentinel.agent.client import AuthenticationRevokedError, Backoff, TelemetryUploader, TransientUploadError
from sentinel.agent.collectors.network import collect_network
from sentinel.agent.collectors.processes import collect_processes
from sentinel.agent.collectors.security_logs import LinuxAuthLogReader, parse_linux_auth_lines, parse_windows_events_xml
from sentinel.agent.collectors.services import parse_systemctl_output
from sentinel.agent.collectors.software import parse_dpkg_output
from sentinel.agent.collectors.system import collect_host_info, collect_metrics
from sentinel.agent.config import AgentConfig, AgentCredentials
from sentinel.agent.fim import FileIntegrityMonitor, FimConfigError, FimSettings, sha256_file
from sentinel.common.schemas import FimChangeType, SecurityEventType
from tests.conftest import make_batch

# --------------------------------------------------------------------------- FIM


def _fim(tmp_path: Path, **kw: object) -> FileIntegrityMonitor:
    watched = tmp_path / "watched"
    watched.mkdir(exist_ok=True)
    return FileIntegrityMonitor(FimSettings(paths=[str(watched)], **kw), tmp_path / "state")  # type: ignore[arg-type]


def test_sha256_matches_hashlib(tmp_path: Path) -> None:
    f = tmp_path / "f.bin"
    f.write_bytes(b"x" * 3_000_000)  # spans several read chunks
    assert sha256_file(f) == hashlib.sha256(b"x" * 3_000_000).hexdigest()


def test_fim_detects_create_modify_delete(tmp_path: Path) -> None:
    fim = _fim(tmp_path)
    w = tmp_path / "watched"
    (w / "a.conf").write_text("one")
    (w / "b.conf").write_text("two")
    (w / "sub").mkdir()
    (w / "sub" / "c.conf").write_text("three")
    assert fim.check() == []  # first run creates the baseline
    assert fim.summary().files_tracked == 3

    (w / "a.conf").write_text("ONE (tampered)")
    (w / "b.conf").unlink()
    (w / "new.conf").write_text("new")
    changes = {c.path.replace("\\", "/").split("watched/")[1]: c for c in fim.check()}
    assert changes["a.conf"].change_type is FimChangeType.MODIFIED
    assert changes["a.conf"].old_sha256 == hashlib.sha256(b"one").hexdigest()
    assert changes["b.conf"].change_type is FimChangeType.DELETED
    assert changes["new.conf"].change_type is FimChangeType.CREATED
    assert fim.check() == []  # changes are reported exactly once


def test_fim_baseline_persists_across_restarts(tmp_path: Path) -> None:
    fim = _fim(tmp_path)
    (tmp_path / "watched" / "x").write_text("1")
    fim.create_baseline()
    (tmp_path / "watched" / "x").write_text("2")
    reloaded = _fim(tmp_path)
    [change] = reloaded.check()
    assert change.change_type is FimChangeType.MODIFIED
    data = json.loads((tmp_path / "state" / "fim_baseline.json").read_text())
    assert len(data["files"]) == 1


def test_fim_excludes_and_size_limit(tmp_path: Path) -> None:
    fim = _fim(tmp_path, exclude=["*.log"], max_file_size_bytes=10)
    w = tmp_path / "watched"
    (w / "app.log").write_text("ignored")
    (w / "big.bin").write_bytes(b"0" * 100)
    (w / "ok.txt").write_text("small")
    assert {Path(p).name for p in fim.scan()} == {"ok.txt"}


def test_fim_refuses_filesystem_root(tmp_path: Path) -> None:
    root = Path(tmp_path.anchor)
    with pytest.raises(FimConfigError):
        FileIntegrityMonitor(FimSettings(paths=[str(root)]), tmp_path)


def test_fim_without_paths_is_noop(tmp_path: Path) -> None:
    assert FileIntegrityMonitor(FimSettings(paths=[]), tmp_path).check() == []


# --------------------------------------------------------------------------- log parsers


def test_parse_linux_auth_lines() -> None:
    now = datetime(2026, 3, 10, 12, 0, tzinfo=UTC)
    lines = [
        "Mar 10 11:59:01 web sshd[811]: Failed password for invalid user admin from 203.0.113.5 port 5022 ssh2",
        "Mar 10 11:59:05 web sshd[811]: Accepted publickey for deploy from 203.0.113.5 port 5023 ssh2",
        "2026-03-10T11:59:09.123+00:00 web useradd[900]: new user: name=eve, UID=1001, GID=1001",
        "Mar 10 11:59:10 web usermod[901]: add 'eve' to group 'sudo'",
        "Mar 10 11:59:11 web usermod[902]: add 'eve' to group 'docker'",
        "Mar 10 11:59:12 web CRON[1]: pam_unix(cron:session): session opened for user root",
    ]
    evs = parse_linux_auth_lines(lines, "linux:/var/log/auth.log", now)
    assert [e.event_type for e in evs] == [
        SecurityEventType.AUTH_FAILURE,
        SecurityEventType.AUTH_SUCCESS,
        SecurityEventType.ACCOUNT_CREATED,
        SecurityEventType.ADMIN_GROUP_CHANGE,
    ]
    assert evs[0].username == "admin" and evs[0].source_ip == "203.0.113.5"
    assert evs[0].occurred_at == datetime(2026, 3, 10, 11, 59, 1, tzinfo=UTC)
    assert evs[3].raw["group"] == "sudo"


def test_syslog_year_rollover() -> None:
    now = datetime(2026, 1, 1, 0, 5, tzinfo=UTC)
    [ev] = parse_linux_auth_lines(
        ["Dec 31 23:59:00 h sshd[1]: Failed password for root from 192.0.2.1 port 1 ssh2"], "s", now
    )
    assert ev.occurred_at.year == 2025


def test_linux_reader_is_incremental_and_handles_rotation(tmp_path: Path) -> None:
    log = tmp_path / "auth.log"
    line = "Mar 10 11:59:01 h sshd[1]: Failed password for root from 192.0.2.1 port 1 ssh2\n"
    log.write_text(line)
    state: dict[str, object] = {}
    reader = LinuxAuthLogReader(state, paths=[log])
    assert len(reader.read()[0]) == 1
    assert reader.read()[0] == []  # nothing new
    with log.open("a") as fh:
        fh.write(line * 2)
    assert len(LinuxAuthLogReader(state, paths=[log]).read()[0]) == 2
    log.write_text(line)  # truncated/rotated
    assert len(LinuxAuthLogReader(state, paths=[log]).read()[0]) == 1


WIN_XML = """<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>4625</EventID>
<EventRecordID>101</EventRecordID><TimeCreated SystemTime='2026-03-10T11:00:00.000Z'/></System><EventData>
<Data Name='TargetUserName'>Administrator</Data><Data Name='IpAddress'>198.51.100.4</Data>
<Data Name='LogonType'>3</Data></EventData></Event>
<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>4624</EventID>
<EventRecordID>102</EventRecordID><TimeCreated SystemTime='2026-03-10T11:00:05.000Z'/></System><EventData>
<Data Name='TargetUserName'>SYSTEM</Data><Data Name='LogonType'>5</Data></EventData></Event>
<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>4732</EventID>
<EventRecordID>103</EventRecordID><TimeCreated SystemTime='2026-03-10T11:01:00.000Z'/></System><EventData>
<Data Name='MemberName'>CN=eve</Data><Data Name='TargetUserName'>Administrators</Data></EventData></Event>"""


def test_parse_windows_events_xml() -> None:
    events, max_record = parse_windows_events_xml(WIN_XML, "Security")
    assert max_record == 103
    assert [e.event_type for e in events] == [SecurityEventType.AUTH_FAILURE, SecurityEventType.ADMIN_GROUP_CHANGE]
    assert events[0].source_ip == "198.51.100.4" and events[0].username == "Administrator"
    assert events[1].username == "CN=eve"  # service logon (type 5) was filtered out


def test_windows_parser_rejects_entity_expansion() -> None:
    bomb = '<!DOCTYPE x [<!ENTITY a "aaaa">]><Event>&a;</Event>'
    with pytest.raises(Exception):  # noqa: B017 - defusedxml raises its own exception types
        parse_windows_events_xml(bomb, "Security")


def test_parse_systemctl_and_dpkg() -> None:
    svc = parse_systemctl_output(
        "ssh.service loaded active running OpenBSD Secure Shell server\n"
        "auditd.service loaded inactive dead Security Auditing Service\nnot-a-unit\n"
    )
    assert [(s.name, s.status) for s in svc] == [("ssh", "running"), ("auditd", "stopped")]
    sw = parse_dpkg_output("openssl\t3.0.13-0ubuntu3\tUbuntu Devs\nbroken-line\n")
    assert sw[0].name == "openssl" and sw[0].version == "3.0.13-0ubuntu3"


# --------------------------------------------------------------------------- live collectors (this host)


def test_collectors_run_on_this_host() -> None:
    info = collect_host_info()
    assert info.hostname and info.os_family in {"windows", "linux", "darwin", "other"}
    m = collect_metrics(cpu_sample_seconds=0.05)
    assert 0 <= m.cpu_percent <= 100 and m.process_count > 0
    procs = collect_processes()
    assert any(p.pid > 0 for p in procs)
    conns, listening = collect_network()
    assert isinstance(conns, list) and isinstance(listening, list)


# --------------------------------------------------------------------------- config & client


def test_config_from_dict_validates() -> None:
    cfg = AgentConfig.from_dict(
        {"server_url": "https://s:8443", "intervals": {"metrics": 1}, "fim": {"paths": ["/etc"]}}
    )
    assert cfg.intervals["metrics"] == 5  # clamped to the minimum
    with pytest.raises(ValueError):
        AgentConfig.from_dict({"intervals": {"bogus": 10}})
    with pytest.raises(ValueError):
        AgentConfig.from_dict({"server_url": "ftp://x"})


def test_credentials_roundtrip(tmp_path: Path) -> None:
    creds = AgentCredentials("id-1", "sak_secret", "https://s")
    creds.save(tmp_path / "c.json")
    assert AgentCredentials.load(tmp_path / "c.json") == creds


def test_backoff_grows_and_caps() -> None:
    b = Backoff(base=1, cap=8)
    delays = [b.next_delay() for _ in range(6)]
    assert delays[0] <= 1 and all(d <= 8 for d in delays) and delays[-1] >= 4
    b.reset()
    assert b.next_delay() <= 1


def _uploader(tmp_path: Path, handler: object) -> TelemetryUploader:
    up = TelemetryUploader(
        AgentConfig(state_dir=tmp_path, max_spooled_batches=3), AgentCredentials("id", "sak_k", "http://server")
    )
    up._client = httpx.Client(base_url="http://server", transport=httpx.MockTransport(handler))  # type: ignore[arg-type]
    return up


def test_uploader_spools_on_failure_and_flushes_in_order(tmp_path: Path) -> None:
    calls: list[str] = []
    state = {"fail": True}

    def handler(req: httpx.Request) -> httpx.Response:
        if state["fail"]:
            return httpx.Response(503)
        calls.append(json.loads(req.content)["agent_version"])
        return httpx.Response(
            200,
            json={"accepted": True, "alerts_created": 0, "alerts_updated": 0, "server_time": "2026-01-01T00:00:00Z"},
        )

    up = _uploader(tmp_path, handler)
    for i in range(5):
        with pytest.raises(TransientUploadError):
            up.submit(make_batch(agent_version=f"v{i}"))
    assert up.spooled == 3  # bounded: oldest dropped
    state["fail"] = False
    up.submit(make_batch(agent_version="v5"))
    assert calls == ["v3", "v4", "v5"] and up.spooled == 0  # new batch also counts toward the cap


def test_uploader_auth_and_rate_limit_errors(tmp_path: Path) -> None:
    up = _uploader(tmp_path, lambda r: httpx.Response(401))
    with pytest.raises(AuthenticationRevokedError):
        up.submit(make_batch())
    up = _uploader(tmp_path, lambda r: httpx.Response(429, headers={"Retry-After": "42"}))
    with pytest.raises(TransientUploadError) as exc:
        up.submit(make_batch())
    assert exc.value.retry_after == 42


def test_cli_accepts_config_before_or_after_subcommand(tmp_path: Path) -> None:
    from sentinel.agent.cli import _parser

    cfg = tmp_path / "a.toml"
    for argv in (
        ["-c", str(cfg), "run"],
        ["run", "--config", str(cfg)],
        ["--config", str(cfg), "enroll", "--token", "t"],
    ):
        assert _parser().parse_args(argv).config == cfg
    assert _parser().parse_args(["run"]).config is None
