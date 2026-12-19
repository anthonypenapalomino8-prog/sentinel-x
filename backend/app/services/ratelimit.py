import time
from collections import defaultdict, deque


class RateLimiter:
    """Sliding-window limiter (in-memory; replace with Redis for multi-process deployments)."""

    def __init__(self, limit: int, window_seconds: int):
        self.limit, self.window = limit, window_seconds
        self.hits: dict[str, deque] = defaultdict(deque)

    def _gc(self, now: float) -> None:
        """Bounded memory: drop keys whose window has fully expired once the table grows."""
        for k in [k for k, q in self.hits.items() if not q or now - q[-1] > self.window]:
            del self.hits[k]

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        if len(self.hits) > 5000:
            self._gc(now)
        q = self.hits[key]
        while q and now - q[0] > self.window:
            q.popleft()
        if len(q) >= self.limit:
            return False
        q.append(now)
        return True

    def reset(self) -> None:
        self.hits.clear()


login_limiter = RateLimiter(limit=10, window_seconds=60)

# Per-account throttle independent of the client address: stops password/TOTP guessing spread over many IPs.
account_limiter = RateLimiter(limit=20, window_seconds=900)
