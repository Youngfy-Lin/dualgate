"""A single-threaded token bucket with an injectable clock."""
import math
import time


class TokenBucket:
    def __init__(self, capacity: int, rate: float):
        if type(capacity) is not int or capacity < 1 or not math.isfinite(rate) or rate <= 0:
            raise ValueError("Expected positive capacity and refill rate")
        self.capacity = capacity
        self.rate = rate
        self.tokens = float(capacity)
        self.last = None

    def allow(self, now: float | None = None) -> bool:
        now = time.monotonic() if now is None else now
        if not math.isfinite(now) or (self.last is not None and now < self.last):
            raise ValueError("Expected a finite, nondecreasing timestamp")
        if self.last is not None:
            self.tokens = min(self.capacity, self.tokens + (now - self.last) * self.rate)
        self.last = now
        if self.tokens < 1:
            return False
        self.tokens -= 1
        return True
