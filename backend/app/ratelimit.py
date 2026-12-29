"""Rate limiting, progressive login delay, and pluggable CAPTCHA verification hooks.

Defaults to a thread-safe in-memory sliding window so local tests/dev work with zero
external services. A Redis adapter interface is included for production deployment
when REDIS_URL is configured (note: not executed against a live Redis server locally).
"""

from collections import deque
import threading
import time
from typing import Protocol


class RateLimiter(Protocol):
    def allow(self, key: str, limit: int, window_sec: int, now_sec: float | None = None) -> tuple[bool, int]:
        """Returns (allowed, retry_after_sec)."""
        ...


class InMemoryRateLimiter:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._buckets: dict[str, deque[float]] = {}

    def allow(self, key: str, limit: int, window_sec: int, now_sec: float | None = None) -> tuple[bool, int]:
        now = time.monotonic() if now_sec is None else now_sec
        cutoff = now - window_sec
        with self._lock:
            dq = self._buckets.setdefault(key, deque())
            while dq and dq[0] <= cutoff:
                dq.popleft()
            if len(dq) >= limit:
                retry_after = max(1, int(window_sec - (now - dq[0])) + 1)
                return False, retry_after
            dq.append(now)
            return True, 0


class RedisRateLimiter:
    """Sliding-window Redis rate limiter (optional; requires redis-py + live Redis)."""

    def __init__(self, redis_url: str) -> None:
        import redis  # Optional dependency; only imported when REDIS_URL is set

        self._client = redis.Redis.from_url(redis_url, decode_responses=True)

    def allow(self, key: str, limit: int, window_sec: int, now_sec: float | None = None) -> tuple[bool, int]:
        now = time.time() if now_sec is None else now_sec
        redis_key = f"rqm:rl:{key}"
        cutoff = now - window_sec
        pipe = self._client.pipeline()
        pipe.zremrangebyscore(redis_key, 0, cutoff)
        pipe.zcard(redis_key)
        _, count = pipe.execute()
        if int(count) >= limit:
            return False, window_sec
        pipe = self._client.pipeline()
        pipe.zadd(redis_key, {f"{now}:{time.monotonic_ns()}": now})
        pipe.expire(redis_key, window_sec + 5)
        pipe.execute()
        return True, 0


def build_rate_limiter(redis_url: str) -> RateLimiter:
    if redis_url.strip():
        return RedisRateLimiter(redis_url.strip())
    return InMemoryRateLimiter()


def progressive_lockout_seconds(failed_count: int) -> int:
    """Exponential delay after repeated failed staff logins (capped at 15 min)."""
    if failed_count < 3:
        return 0
    return min(900, 2 ** min(failed_count - 2, 10))


class CaptchaVerifier(Protocol):
    def verify(self, token: str | None, remote_ip: str | None) -> bool: ...


class RejectMissingCaptchaVerifier:
    """Fail-closed placeholder verifier used when CAPTCHA is required in hardened mode."""

    def verify(self, token: str | None, remote_ip: str | None) -> bool:
        # Never bypass with a hardcoded string in production; integrate Turnstile/hCaptcha here.
        return False
