"""In-process sliding-window rate limiter.

Each key keeps a deque of request timestamps; a request is allowed if fewer than ``limit``
timestamps fall inside the window. This is exact (no fixed-window burst at boundaries) and
O(1) amortised per request.

Limitation (documented in the threat model): state is per-process. Running several API
replicas needs a shared store such as Redis; the interface here is small enough to swap.
"""

from __future__ import annotations

import threading
import time
from collections import deque
from collections.abc import Callable


class SlidingWindowLimiter:
    def __init__(self, clock: Callable[[], float] = time.monotonic, max_keys: int = 100_000):
        self._clock = clock
        self._hits: dict[str, deque[float]] = {}
        self._lock = threading.Lock()
        self._max_keys = max_keys

    def hit(self, key: str, limit: int, window_seconds: float) -> tuple[bool, float]:
        """Record a request. Returns (allowed, retry_after_seconds)."""
        now = self._clock()
        with self._lock:
            if len(self._hits) > self._max_keys:
                self._evict(now, window_seconds)
            bucket = self._hits.setdefault(key, deque())
            while bucket and bucket[0] <= now - window_seconds:
                bucket.popleft()
            if len(bucket) >= limit:
                return False, max(bucket[0] + window_seconds - now, 0.0)
            bucket.append(now)
            return True, 0.0

    def _evict(self, now: float, window_seconds: float) -> None:
        stale = [k for k, b in self._hits.items() if not b or b[-1] <= now - window_seconds]
        for key in stale:
            del self._hits[key]

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()
