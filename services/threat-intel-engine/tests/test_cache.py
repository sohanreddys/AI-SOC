from __future__ import annotations

import asyncio

from threat_intel.cache import TTLCache


def test_set_then_get_returns_value():
    cache: TTLCache[str] = TTLCache(ttl_seconds=60)
    cache.set("k1", "v1")
    assert cache.get("k1") == "v1"


def test_missing_key_returns_none():
    cache: TTLCache[str] = TTLCache(ttl_seconds=60)
    assert cache.get("missing") is None


async def test_entry_expires_after_ttl():
    cache: TTLCache[str] = TTLCache(ttl_seconds=0.1)
    cache.set("k1", "v1")
    await asyncio.sleep(0.2)
    assert cache.get("k1") is None


def test_max_size_evicts_least_recently_used():
    cache: TTLCache[str] = TTLCache(ttl_seconds=60, max_size=2)
    cache.set("k1", "v1")
    cache.set("k2", "v2")
    cache.set("k3", "v3")  # should evict k1
    assert cache.get("k1") is None
    assert cache.get("k2") == "v2"
    assert cache.get("k3") == "v3"


def test_get_refreshes_recency_protecting_from_eviction():
    cache: TTLCache[str] = TTLCache(ttl_seconds=60, max_size=2)
    cache.set("k1", "v1")
    cache.set("k2", "v2")
    cache.get("k1")  # k1 is now most-recently-used
    cache.set("k3", "v3")  # should evict k2, not k1
    assert cache.get("k1") == "v1"
    assert cache.get("k2") is None


async def test_sweep_removes_expired_entries():
    cache: TTLCache[str] = TTLCache(ttl_seconds=0.1)
    cache.set("k1", "v1")
    cache.set("k2", "v2")
    await asyncio.sleep(0.2)
    cache.sweep()
    assert len(cache) == 0
