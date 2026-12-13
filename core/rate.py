"""core/rate.py — process-wide token-bucket rate limiter for recon HTTP calls."""

from __future__ import annotations

import threading
import time

_lock = threading.Lock()
_rate: float = 0.0
_next_at: float = 0.0


def configure(requests_per_second: float | None) -> None:
    """Set the global request rate. ``0`` or ``None`` disables throttling."""
    global _rate, _next_at
    with _lock:
        _rate = max(0.0, float(requests_per_second or 0.0))
        _next_at = 0.0


def wait() -> None:
    """Block until the next request is allowed."""
    global _next_at
    with _lock:
        rate = _rate
        if rate <= 0:
            return
        now = time.monotonic()
        if _next_at < now:
            _next_at = now
        _next_at += 1.0 / rate
        delay = _next_at - now
    if delay > 0:
        time.sleep(delay)
