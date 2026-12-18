"""Token-bucket rate limiting keyed by role."""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass


@dataclass
class _Bucket:
    capacity: float
    refill_per_sec: float
    tokens: float
    updated: float


class RateLimiter:
    """A token bucket per key. Keys without a configured bucket are unlimited."""

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self._buckets: dict[str, _Bucket] = {}

    def configure(self, key: str, calls: int, per_seconds: float) -> None:
        now = self._clock()
        self._buckets[key] = _Bucket(float(calls), calls / per_seconds, float(calls), now)

    def try_acquire(self, key: str) -> bool:
        bucket = self._buckets.get(key)
        if bucket is None:
            return True
        now = self._clock()
        bucket.tokens = min(bucket.capacity, bucket.tokens + (now - bucket.updated) * bucket.refill_per_sec)
        bucket.updated = now
        if bucket.tokens >= 1.0:
            bucket.tokens -= 1.0
            return True
        return False
