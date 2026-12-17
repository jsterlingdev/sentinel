"""Real-time event feed over WebSocket.

Browsers cannot set an Authorization header on WebSocket connections, and putting the token
in the URL would leak it into proxy/access logs. Instead the client sends the token as the
first message; the server closes the socket if it does not arrive within a few seconds.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
from urllib.parse import urlsplit

from fastapi import APIRouter, WebSocket, WebSocketDisconnect
from starlette.concurrency import run_in_threadpool

from sentinel.server.api.deps import resolve_user
from sentinel.server.realtime import broadcaster

router = APIRouter()
AUTH_TIMEOUT_SECONDS = 5.0
POLICY_VIOLATION = 1008


def _authenticate(ws: WebSocket, token: str) -> int | None:
    with ws.app.state.db.session() as session:
        user = resolve_user(session, token, ws.app.state.settings.secret_key.get_secret_value())
        return user.id if user else None


def _origin_allowed(origin: str, ws: WebSocket) -> bool:
    """Same-origin (dashboard served by this API) or an explicitly configured CORS origin."""
    if origin in ws.app.state.settings.cors_origins:
        return True
    return urlsplit(origin).netloc.lower() == ws.headers.get("host", "").lower()


@router.websocket("/ws")
async def events_socket(ws: WebSocket) -> None:
    origin = ws.headers.get("origin")
    if origin and not _origin_allowed(origin, ws):
        await ws.close(code=POLICY_VIOLATION)  # cross-site WebSocket hijacking protection
        return
    await ws.accept()
    try:
        raw = await asyncio.wait_for(ws.receive_text(), timeout=AUTH_TIMEOUT_SECONDS)
        token = str(json.loads(raw).get("token", ""))[:4096]
    except (TimeoutError, ValueError, AttributeError, WebSocketDisconnect):
        with contextlib.suppress(Exception):
            await ws.close(code=POLICY_VIOLATION)
        return
    user_id = await run_in_threadpool(_authenticate, ws, token)
    if user_id is None:
        await ws.close(code=POLICY_VIOLATION)
        return

    queue = broadcaster.subscribe()
    await ws.send_json({"type": "hello", "data": {"subscribers": broadcaster.subscriber_count}})

    async def pump() -> None:
        while True:
            await ws.send_json(await queue.get())

    async def drain() -> None:
        while True:
            await ws.receive_text()  # ignore client messages; detects disconnects

    tasks = [asyncio.create_task(pump()), asyncio.create_task(drain())]
    try:
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    finally:
        for t in tasks:
            t.cancel()
        broadcaster.unsubscribe(queue)
