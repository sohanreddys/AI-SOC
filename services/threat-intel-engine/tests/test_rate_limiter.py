from __future__ import annotations

import asyncio
import time

from threat_intel.rate_limiter import RateLimiter


async def test_calls_within_limit_do_not_block():
    limiter = RateLimiter(max_calls=5, period_seconds=10.0)
    start = time.monotonic()
    for _ in range(5):
        await limiter.acquire()
    assert time.monotonic() - start < 0.5


async def test_exceeding_limit_blocks_until_window_frees_up():
    limiter = RateLimiter(max_calls=2, period_seconds=0.3)
    await limiter.acquire()
    await limiter.acquire()

    start = time.monotonic()
    await limiter.acquire()  # must wait for the first call's window to expire
    elapsed = time.monotonic() - start

    assert elapsed >= 0.2  # comfortably less than 0.3 to allow for scheduling jitter


async def test_concurrent_acquires_are_serialized_correctly():
    limiter = RateLimiter(max_calls=3, period_seconds=0.3)

    async def worker():
        await limiter.acquire()
        return time.monotonic()

    start = time.monotonic()
    times = await asyncio.gather(*(worker() for _ in range(6)))
    # First 3 should be near-immediate, next 3 must wait for the window.
    early = [t - start for t in times if t - start < 0.15]
    late = [t - start for t in times if t - start >= 0.15]
    assert len(early) == 3
    assert len(late) == 3
