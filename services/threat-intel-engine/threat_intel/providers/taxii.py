# TAXII 2.1 (https://docs.oasis-open.org/cti/taxii/v2.1/) client + a
# feed-based `ThreatIntelProvider` — the same "periodically pull the
# whole feed into an in-memory index, answer lookups with zero network
# calls" shape `openphish.py` already uses (see that provider's own
# docstring), because TAXII's real API is a discover -> api-roots ->
# collections -> objects pull/poll protocol, not a per-indicator query
# endpoint the way VirusTotal/AbuseIPDB/OTX/URLHaus are.
#
# Incremental polling via `added_after`: after an initial full poll, every
# subsequent refresh only asks the collection for objects added since the
# last successful poll's newest timestamp — the real, documented TAXII
# 2.1 mechanism for this (the `added_after` query parameter on the
# objects endpoint), not a full re-fetch on every refresh.

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass

import httpx

from ..actor_mapping import from_stix_campaign, from_stix_threat_actor
from ..attack_mapping import from_stix_attack_pattern
from ..context import ProviderContext
from ..models import Indicator, IndicatorType, ProviderVerdict
from ..rate_limiter import RateLimiter
from ..stix import parse_stix_pattern
from .base import ThreatIntelProvider

_TAXII_MEDIA_TYPE = "application/taxii+json;version=2.1"


@dataclass(frozen=True, slots=True)
class TaxiiConfig:
    # Either `discovery_url` (this provider walks discovery -> api-roots
    # -> the first readable collection itself) or `collection_url` (a
    # direct `.../collections/{id}/` URL, when the operator already knows
    # which collection to poll and wants to skip discovery on every
    # process start).
    discovery_url: str | None = None
    collection_url: str | None = None
    username: str | None = None
    password: str | None = None
    refresh_seconds: float = 900.0
    rate_limit_max_calls: int = 30
    rate_limit_period_seconds: float = 60.0


class TaxiiProvider(ThreatIntelProvider):
    name = "taxii"
    supported_types = frozenset({IndicatorType.IP, IndicatorType.DOMAIN, IndicatorType.URL, IndicatorType.HASH})

    def __init__(self, config: TaxiiConfig, client: httpx.AsyncClient | None = None) -> None:
        self._config = config
        self._client = client
        self._rate_limiter = RateLimiter(config.rate_limit_max_calls, config.rate_limit_period_seconds)
        self._indicators: dict[tuple[IndicatorType, str], dict] = {}
        self._relationships: list[dict] = []
        self._objects_by_id: dict[str, dict] = {}
        self._last_refresh: float | None = None
        self._last_added_after: str | None = None
        self._lock = asyncio.Lock()

    @property
    def configured(self) -> bool:
        return bool(self._config.discovery_url or self._config.collection_url)

    @property
    def indexed_indicator_count(self) -> int:
        return len(self._indicators)

    def _auth(self) -> tuple[str, str] | None:
        if self._config.username and self._config.password:
            return (self._config.username, self._config.password)
        return None

    async def _resolve_collection_url(self, client: httpx.AsyncClient) -> str | None:
        if self._config.collection_url:
            return self._config.collection_url

        await self._rate_limiter.acquire()
        response = await client.get(self._config.discovery_url, headers={"Accept": _TAXII_MEDIA_TYPE}, auth=self._auth())
        response.raise_for_status()
        api_roots = response.json().get("api_roots") or []
        if not api_roots:
            return None
        api_root = api_roots[0].rstrip("/") + "/"

        await self._rate_limiter.acquire()
        response = await client.get(f"{api_root}collections/", headers={"Accept": _TAXII_MEDIA_TYPE}, auth=self._auth())
        response.raise_for_status()
        collections = response.json().get("collections") or []
        readable = [c for c in collections if c.get("can_read", True)]
        if not readable:
            return None
        return f"{api_root}collections/{readable[0]['id']}/"

    async def _ensure_fresh(self) -> None:
        if self._last_refresh is not None and (time.monotonic() - self._last_refresh) < self._config.refresh_seconds:
            return
        async with self._lock:
            if self._last_refresh is not None and (time.monotonic() - self._last_refresh) < self._config.refresh_seconds:
                return
            await self.refresh()

    async def refresh(self) -> bool:
        client = self._client or httpx.AsyncClient(timeout=20.0)
        owns_client = self._client is None
        try:
            collection_url = await self._resolve_collection_url(client)
            if collection_url is None:
                self._last_refresh = time.monotonic()
                return False

            params: dict[str, str] = {}
            if self._last_added_after:
                params["added_after"] = self._last_added_after

            await self._rate_limiter.acquire()
            response = await client.get(
                f"{collection_url}objects/", params=params, headers={"Accept": _TAXII_MEDIA_TYPE}, auth=self._auth()
            )
            response.raise_for_status()
            objects = response.json().get("objects") or []
            self._ingest(objects)
            self._last_refresh = time.monotonic()
            timestamps = [o.get("modified") or o.get("created") for o in objects if isinstance(o, dict)]
            timestamps = [t for t in timestamps if isinstance(t, str)]
            if timestamps:
                self._last_added_after = max(timestamps)
            return True
        except httpx.HTTPError:
            self._last_refresh = time.monotonic()  # don't hammer a failing server every lookup
            return False
        finally:
            if owns_client:
                await client.aclose()

    def _ingest(self, objects: list[dict]) -> None:
        for obj in objects:
            obj_id = obj.get("id")
            if isinstance(obj_id, str):
                self._objects_by_id[obj_id] = obj
        for obj in objects:
            if obj.get("type") == "indicator":
                indicator = parse_stix_pattern(obj.get("pattern", ""))
                if indicator is not None:
                    self._indicators[(indicator.type, indicator.value)] = obj
            elif obj.get("type") == "relationship":
                self._relationships.append(obj)

    async def lookup(self, indicator: Indicator) -> ProviderVerdict:
        if not self.configured:
            return ProviderVerdict(self.name, indicator, None, None, "TAXII collection not configured", {}, error="not configured")
        if indicator.type not in self.supported_types:
            return ProviderVerdict(self.name, indicator, None, None, "unsupported indicator type", {}, error="unsupported indicator type")

        await self._ensure_fresh()
        obj = self._indicators.get((indicator.type, indicator.value))
        found = obj is not None
        score = 100.0 if found else 0.0
        if found:
            confidence = obj.get("confidence")
            detail = f"present in TAXII collection" + (f" (confidence={confidence})" if confidence is not None else "")
        else:
            detail = f"not found among {len(self._indicators)} indexed TAXII indicators"
        return ProviderVerdict(self.name, indicator, found, score, detail, obj or {})

    async def get_context(self, indicator: Indicator) -> ProviderContext | None:
        await self._ensure_fresh()
        obj = self._indicators.get((indicator.type, indicator.value))
        if obj is None:
            return None

        obj_id = obj.get("id")
        related_ids: set[str] = set()
        for rel in self._relationships:
            if rel.get("source_ref") == obj_id:
                related_ids.add(rel.get("target_ref"))
            elif rel.get("target_ref") == obj_id:
                related_ids.add(rel.get("source_ref"))

        actors, campaigns, attack_patterns, related_indicators = [], [], [], []
        for related_id in related_ids:
            related_obj = self._objects_by_id.get(related_id)
            if related_obj is None:
                continue
            obj_type = related_obj.get("type")
            if obj_type == "threat-actor":
                actor = from_stix_threat_actor(related_obj, self.name)
                if actor is not None:
                    actors.append(actor)
            elif obj_type == "campaign":
                campaign = from_stix_campaign(related_obj, self.name)
                if campaign is not None:
                    campaigns.append(campaign)
            elif obj_type == "attack-pattern":
                pattern = from_stix_attack_pattern(related_obj, self.name)
                if pattern is not None:
                    attack_patterns.append(pattern)
            elif obj_type == "indicator":
                related_indicator = parse_stix_pattern(related_obj.get("pattern", ""))
                if related_indicator is not None:
                    related_indicators.append(related_indicator)

        return ProviderContext(
            provider=self.name,
            threat_actors=tuple(actors),
            campaigns=tuple(campaigns),
            attack_patterns=tuple(attack_patterns),
            related_indicators=tuple(related_indicators),
            native_confidence=obj.get("confidence"),
            raw=obj,
        )
