from __future__ import annotations

import time
from collections import deque
from collections.abc import Callable


class RateLimiter:
    """Sliding-window limiter. The injected clock makes quota tests deterministic."""

    def __init__(
        self, limit: int, window_seconds: float, clock: Callable[[], float] = time.monotonic
    ):
        if limit < 1 or window_seconds <= 0:
            raise ValueError("limit and window must be positive")
        self.limit = limit
        self.window_seconds = window_seconds
        self.clock = clock
        self._calls: deque[float] = deque()

    def wait(self) -> float:
        now = self.clock()
        while self._calls and now - self._calls[0] >= self.window_seconds:
            self._calls.popleft()
        if len(self._calls) >= self.limit:
            return self._calls[0] + self.window_seconds - now
        self._calls.append(now)
        return 0.0

    def acquire(self, sleep: Callable[[float], None] = time.sleep) -> None:
        delay = self.wait()
        if delay > 0:
            sleep(delay)
            self.acquire(sleep)
