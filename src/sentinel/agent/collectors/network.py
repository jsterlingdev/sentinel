"""Local network visibility: active connections and listening sockets on THIS host only.

The agent never scans or probes other machines; it only reads the local socket table.
"""

from __future__ import annotations

import socket
from typing import Any

import psutil

from sentinel.common.schemas import ConnectionInfo, ListeningPort, Protocol


def _process_names() -> dict[int, str]:
    names: dict[int, str] = {}
    for proc in psutil.process_iter(["pid", "name"], ad_value=None):
        if proc.info.get("pid") is not None:
            names[proc.info["pid"]] = proc.info.get("name") or ""
    return names


def _read_socket_table() -> list[Any]:
    try:
        return list(psutil.net_connections(kind="inet"))
    except psutil.AccessDenied:
        # macOS and hardened Linux require elevation for the full table; fall back to
        # sockets owned by processes we can inspect.
        conns = []
        for proc in psutil.process_iter():
            try:
                conns.extend(proc.net_connections(kind="inet"))
            except (psutil.AccessDenied, psutil.NoSuchProcess):
                continue
        return conns


def collect_network(
    max_connections: int = 5000,
) -> tuple[list[ConnectionInfo], list[ListeningPort]]:
    names = _process_names()
    connections: list[ConnectionInfo] = []
    listening: list[ListeningPort] = []
    seen_listeners: set[tuple[str, str, int]] = set()

    for conn in _read_socket_table():
        protocol = Protocol.TCP if conn.type == socket.SOCK_STREAM else Protocol.UDP
        if not conn.laddr:
            continue
        local_ip, local_port = conn.laddr.ip, conn.laddr.port
        pid = conn.pid if conn.pid and conn.pid > 0 else None
        pname = names.get(pid, "") if pid else ""

        is_listener = (protocol is Protocol.TCP and conn.status == psutil.CONN_LISTEN) or (
            protocol is Protocol.UDP and not conn.raddr
        )
        if is_listener:
            key = (protocol.value, local_ip, local_port)
            if key not in seen_listeners:
                seen_listeners.add(key)
                listening.append(
                    ListeningPort(
                        protocol=protocol,
                        address=local_ip,
                        port=local_port,
                        pid=pid,
                        process_name=pname,
                    )
                )
            continue

        connections.append(
            ConnectionInfo(
                protocol=protocol,
                local_address=local_ip,
                local_port=local_port,
                remote_address=conn.raddr.ip if conn.raddr else "",
                remote_port=conn.raddr.port if conn.raddr else 0,
                status=conn.status or "",
                pid=pid,
                process_name=pname,
            )
        )

    listening.sort(key=lambda p: (p.protocol.value, p.port))
    return connections[:max_connections], listening[:1000]
