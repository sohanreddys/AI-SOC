# The odd one out architecturally: OpenPhish's free community feed is a
# plain-text bulk list refreshed roughly hourly, not a per-indicator query
# API — so this provider is pull-based rather than query-based. It
# periodically GETs the whole feed into an in-memory set and answers
# lookups from that set with zero network calls per lookup, which is both
# far faster than a query-based provider and the only way this feed is
# meant to be used (there's no per-URL endpoint to call). The set is
# *replaced*, not appended to, on each refresh — memory stays bounded to
# one feed's worth of URLs (a few thousand) regardless of how long the
# process runs, and a refresh failure keeps serving the last-known feed
# rather than going blind.
#
# openphish.com/feed.txt currently 302-redirects to a GitHub-hosted mirror
# (verified live) — `follow_redirects=True` is required, or `response.text`
# silently becomes the redirect's HTML body instead of the feed, which
# `raise_for_status()` would NOT catch (3xx isn't an error status) and
# would corrupt the feed with garbage "URLs" with no visible failure.

from __future__ import annotations

import asyncio
import time

import httpx

from ..config import ProviderConfig
from ..models import Indicator, IndicatorType, ProviderVerdict
from .base import ThreatIntelProvider

_DEFAULT_FEED_URL = "https://openphish.com/feed.txt"


class OpenPhishProvider(ThreatIntelProvider):
    name = "openphish"
    supported_types = frozenset({IndicatorType.URL})

    def __init__(
        self,
        config: ProviderConfig,
        client: httpx.AsyncClient | None = None,
        refresh_seconds: float = 3600.0,
    ) -> None:
        self._config = config
        self._client = client
        self._feed_url = config.base_url or _DEFAULT_FEED_URL
        self._refresh_seconds = refresh_seconds
        self._feed: frozenset[str] = frozenset()
        self._last_refresh: float | None = None
        self._lock = asyncio.Lock()

    @property
    def configured(self) -> bool:
        return True  # keyless public feed

    @property
    def feed_size(self) -> int:
        return len(self._feed)

    async def _ensure_fresh(self) -> None:
        if self._last_refresh is not None and (time.monotonic() - self._last_refresh) < self._refresh_seconds:
            return
        async with self._lock:
            if self._last_refresh is not None and (time.monotonic() - self._last_refresh) < self._refresh_seconds:
                return
            await self.refresh()

    async def refresh(self) -> bool:
        client = self._client or httpx.AsyncClient(timeout=15.0, follow_redirects=True)
        owns_client = self._client is None
        try:
            response = await client.get(self._feed_url)
            response.raise_for_status()
            self._feed = frozenset(line.strip() for line in response.text.splitlines() if line.strip())
            self._last_refresh = time.monotonic()
            return True
        except httpx.HTTPError:
            self._last_refresh = time.monotonic()  # don't hammer a failing feed every lookup
            return False
        finally:
            if owns_client:
                await client.aclose()

    async def lookup(self, indicator: Indicator) -> ProviderVerdict:
        if indicator.type not in self.supported_types:
            return ProviderVerdict(self.name, indicator, None, None, "unsupported indicator type", {}, error="unsupported indicator type")

        await self._ensure_fresh()
        found = indicator.value in self._feed
        score = 100.0 if found else 0.0
        detail = "present in OpenPhish feed" if found else f"not in current feed ({len(self._feed)} entries)"
        return ProviderVerdict(self.name, indicator, found, score, detail, {"feed_size": len(self._feed)})
