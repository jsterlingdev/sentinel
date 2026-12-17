"""``sentinel-agent`` command line.

    sentinel-agent collect --pretty            # one local snapshot, nothing sent anywhere
    sentinel-agent enroll --token <token>      # exchange a one-time token for credentials
    sentinel-agent run                         # continuous monitoring
    sentinel-agent fim-baseline                # (re)build the FIM baseline
"""

from __future__ import annotations

import argparse
import logging
import os
import sys
from pathlib import Path

from sentinel.agent.client import TelemetryUploader, enroll
from sentinel.agent.collectors.system import collect_host_info
from sentinel.agent.config import AgentConfig, AgentCredentials
from sentinel.agent.fim import FileIntegrityMonitor
from sentinel.agent.runner import AgentLoop, Collector
from sentinel.common.logging import configure_logging

log = logging.getLogger("sentinel.agent")


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="sentinel-agent")
    parser.add_argument("-c", "--config", type=Path, help="path to agent TOML config")
    parser.add_argument("--plain-logs", action="store_true", help="human readable logs")
    sub = parser.add_subparsers(dest="command", required=True)

    collect = sub.add_parser("collect", help="collect one snapshot and print it as JSON")
    collect.add_argument("--pretty", action="store_true")

    enroll_p = sub.add_parser("enroll", help="enroll this host with the Sentinel server")
    enroll_p.add_argument(
        "--token",
        default=os.environ.get("SENTINEL_ENROLLMENT_TOKEN"),
        help="one-time enrollment token (or set SENTINEL_ENROLLMENT_TOKEN)",
    )

    sub.add_parser("run", help="run continuously and upload telemetry")
    sub.add_parser("fim-baseline", help="create a new file integrity baseline")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    config = AgentConfig.load(args.config)
    configure_logging(config.log_level, json_output=not args.plain_logs)

    if args.command == "collect":
        batch = Collector(config).collect(force_all=True)
        output = batch.model_dump_json(indent=2 if args.pretty else None)
        sys.stdout.buffer.write(output.encode("utf-8") + b"\n")
        return 0

    if args.command == "fim-baseline":
        if not config.fim.paths:
            log.error("no [fim] paths configured")
            return 1
        count = FileIntegrityMonitor(config.fim, config.state_dir).create_baseline()
        log.info("FIM baseline created", extra={"files": count})
        return 0

    if args.command == "enroll":
        if not args.token:
            log.error("an enrollment token is required")
            return 1
        creds = enroll(config, args.token, collect_host_info())
        log.info("enrolled", extra={"agent_id": creds.agent_id})
        return 0

    if args.command == "run":
        creds = AgentCredentials.load(config.credentials_path)
        if creds is None:
            log.error("agent not enrolled; run 'sentinel-agent enroll' first")
            return 1
        return AgentLoop(Collector(config), TelemetryUploader(config, creds)).run()

    return 1


if __name__ == "__main__":
    sys.exit(main())
