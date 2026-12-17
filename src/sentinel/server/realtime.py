"""In-process pub/sub that feeds the dashboard's WebSocket.

Messages are attached to the SQLAlchemy session with :func:`queue_broadcast` and only
published after the transaction commits, so the UI never shows an alert that was rolled back.
Publishing is thread-safe: sync request handlers run in a worker thread, subscribers live on
the event loop, and hand-off uses ``call_soon_threadsafe``.
"""

from __future__ import annotations

import asyncio
import logging
import threading
from typing import Any

from sqlalchemy import event
from sqlalchemy.orm import Session

log = logging.getLogger(__name__)

_PENDING_KEY = "sentinel_broadcasts"


class Broadcaster:
    def __init__(self, queue_size: int = 500) -> None:
        self._subs: set[tuple[asyncio.AbstractEventLoop, asyncio.Queue[dict[str, Any]]]] = set()
        self._lock = threading.Lock()
        self._queue_size = queue_size

    def subscribe(self) -> asyncio.Queue[dict[str, Any]]:
        queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(self._queue_size)
        with self._lock:
            self._subs.add((asyncio.get_running_loop(), queue))
        return queue

    def unsubscribe(self, queue: asyncio.Queue[dict[str, Any]]) -> None:
        with self._lock:
            self._subs = {s for s in self._subs if s[1] is not queue}

    @property
    def subscriber_count(self) -> int:
        return len(self._subs)

    def publish(self, message: dict[str, Any]) -> None:
        with self._lock:
            subs = list(self._subs)
        for loop, queue in subs:
            try:
                loop.call_soon_threadsafe(self._put, queue, message)
            except RuntimeError:  # loop closed
                self.unsubscribe(queue)

    @staticmethod
    def _put(queue: asyncio.Queue[dict[str, Any]], message: dict[str, Any]) -> None:
        if queue.full():  # slow consumer: drop oldest rather than block producers
            queue.get_nowait()
        queue.put_nowait(message)


broadcaster = Broadcaster()


def queue_broadcast(session: Session, kind: str, data: dict[str, Any]) -> None:
    session.info.setdefault(_PENDING_KEY, []).append({"type": kind, "data": data})


@event.listens_for(Session, "after_commit")
def _flush_broadcasts(session: Session) -> None:
    for message in session.info.pop(_PENDING_KEY, []):
        broadcaster.publish(message)


@event.listens_for(Session, "after_rollback")
def _drop_broadcasts(session: Session) -> None:
    session.info.pop(_PENDING_KEY, None)
