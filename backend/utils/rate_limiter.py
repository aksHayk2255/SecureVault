"""Thread-safe sliding-window rate limiter for authentication, key, and crypto endpoints."""

import threading
import time
from collections import deque
from typing import Deque, Dict, Optional, Tuple

from starlette.requests import Request

from app.exceptions import RateLimitError
from utils.validators import resolve_client_ip


class SlidingWindowRateLimiter:
    """In-memory per-process sliding-window rate limiter with clearable state for tests."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._buckets: Dict[Tuple[str, str], Deque[float]] = {}

    def check(
        self,
        *,
        bucket: str,
        actor_key: str,
        limit: int,
        window_seconds: int = 60,
    ) -> None:
        """Record a request attempt and raise `RateLimitError` (429) if limit is exceeded."""
        now = time.monotonic()
        cutoff = now - window_seconds
        key = (bucket, actor_key)

        with self._lock:
            history = self._buckets.setdefault(key, deque())
            while history and history[0] <= cutoff:
                history.popleft()

            if len(history) >= limit:
                retry_after = max(1, int(window_seconds - (now - history[0])) + 1)
                raise RateLimitError(
                    message=f"Rate limit exceeded for '{bucket}'. Retry in {retry_after}s.",
                    details={"bucket": bucket, "limit": limit, "retry_after_seconds": retry_after},
                )

            history.append(now)

    def clear(self) -> None:
        """Reset all tracked request counters (for test isolation)."""
        with self._lock:
            self._buckets.clear()


_rate_limiter: Optional[SlidingWindowRateLimiter] = None


def get_rate_limiter() -> SlidingWindowRateLimiter:
    """Return singleton SlidingWindowRateLimiter."""
    global _rate_limiter
    if _rate_limiter is None:
        _rate_limiter = SlidingWindowRateLimiter()
    return _rate_limiter


def enforce_rate_limit(
    request: Request,
    *,
    bucket: str,
    limit: int,
    actor_uid: Optional[str] = None,
    window_seconds: int = 60,
) -> None:
    """Apply sliding-window rate limiting keyed by authenticated UID and resolved peer IP."""
    peer_ip = resolve_client_ip(request) or "unknown_ip"
    actor_key = f"{actor_uid or 'anonymous'}:{peer_ip}"
    get_rate_limiter().check(
        bucket=bucket,
        actor_key=actor_key,
        limit=limit,
        window_seconds=window_seconds,
    )
