# MISP (https://www.misp-project.org/) REST API — `POST /attributes/
# restSearch` with `includeContext: 1`, which is the real, documented
# MISP mechanism for getting each matching Attribute's parent Event (and
# that Event's `Tag`/`Galaxy` entries — MISP's own vehicle for
# threat-actor/campaign/ATT&CK context) back in the same call, rather
# than a second round-trip per hit.
#
# Score/malicious verdict: presence in MISP at all (a curated, actively
# maintained CTI platform an organization deliberately populated) is
# already meaningful; `to_ids` (MISP's own "this is IDS-actionable, not
# just contextual" flag) and the parent Event's `threat_level_id`
# (MISP's 1=High..4=Undefined scale, inverted here to this project's
# 0-100 scale) refine it into a graded score rather than a flat hit/miss.

from __future__ import annotations

from typing import Any

import httpx

from ..actor_mapping import from_misp_galaxy_tag
from ..attack_mapping import from_misp_galaxy_tag as attack_from_misp_tag
from ..config import ProviderConfig
from ..context import Campaign, ProviderContext, ThreatActor
from ..models import Indicator, IndicatorType, ProviderVerdict
from ..rate_limiter import RateLimiter
from .base import ThreatIntelProvider

_DEFAULT_BASE_URL = "https://misp.example.org"

_MISP_TYPES_BY_INDICATOR: dict[IndicatorType, list[str]] = {
    IndicatorType.IP: ["ip-dst", "ip-src"],
    IndicatorType.DOMAIN: ["domain", "hostname"],
    IndicatorType.URL: ["url"],
}
_MISP_HASH_TYPE_BY_LENGTH = {32: "md5", 40: "sha1", 64: "sha256"}

# MISP's own threat_level_id scale, 1 (High) .. 4 (Undefined) -- inverted
# to this project's 0-100 "higher = more severe" convention.
_THREAT_LEVEL_SCORE = {"1": 90.0, "2": 60.0, "3": 30.0, "4": 50.0}
_DEFAULT_THREAT_LEVEL_SCORE = 50.0


def _misp_types_for(indicator: Indicator) -> list[str]:
    if indicator.type is IndicatorType.HASH:
        misp_type = _MISP_HASH_TYPE_BY_LENGTH.get(len(indicator.value))
        return [misp_type] if misp_type else []
    return _MISP_TYPES_BY_INDICATOR.get(indicator.type, [])


class MISPProvider(ThreatIntelProvider):
    name = "misp"
    supported_types = frozenset({IndicatorType.IP, IndicatorType.DOMAIN, IndicatorType.URL, IndicatorType.HASH})

    def __init__(self, config: ProviderConfig, client: httpx.AsyncClient | None = None) -> None:
        self._config = config
        self._client = client
        self._base_url = config.base_url or _DEFAULT_BASE_URL
        self._rate_limiter = RateLimiter(config.rate_limit.max_calls, config.rate_limit.period_seconds)

    @property
    def configured(self) -> bool:
        return bool(self._config.api_key)

    async def _search(self, indicator: Indicator) -> list[dict[str, Any]] | None:
        misp_types = _misp_types_for(indicator)
        if not misp_types:
            return None

        await self._rate_limiter.acquire()
        client = self._client or httpx.AsyncClient(timeout=15.0)
        owns_client = self._client is None
        try:
            response = await client.post(
                f"{self._base_url}/attributes/restSearch",
                json={"returnFormat": "json", "value": indicator.value, "type": misp_types, "includeContext": 1},
                headers={"Authorization": self._config.api_key, "Accept": "application/json", "Content-Type": "application/json"},
            )
            response.raise_for_status()
            return response.json().get("response", {}).get("Attribute", []) or []
        finally:
            if owns_client:
                await client.aclose()

    async def lookup(self, indicator: Indicator) -> ProviderVerdict:
        if not self.configured:
            return ProviderVerdict(self.name, indicator, None, None, "MISP API key not configured", {}, error="not configured")
        if indicator.type not in self.supported_types:
            return ProviderVerdict(self.name, indicator, None, None, "unsupported indicator type", {}, error="unsupported indicator type")
        if indicator.type is IndicatorType.HASH and not _misp_types_for(indicator):
            return ProviderVerdict(self.name, indicator, None, None, f"unsupported hash length ({len(indicator.value)} chars)", {}, error="unsupported hash length")

        try:
            attributes = await self._search(indicator)
        except httpx.HTTPError as exc:
            return ProviderVerdict(self.name, indicator, None, None, "request failed", {}, error=str(exc))

        if not attributes:
            return ProviderVerdict(self.name, indicator, False, 0.0, "no MISP attribute found", {})

        to_ids_hit = any(a.get("to_ids") for a in attributes)
        threat_levels = [a.get("Event", {}).get("threat_level_id") for a in attributes if isinstance(a.get("Event"), dict)]
        threat_levels = [t for t in threat_levels if t is not None]
        score = max((_THREAT_LEVEL_SCORE.get(str(t), _DEFAULT_THREAT_LEVEL_SCORE) for t in threat_levels), default=_DEFAULT_THREAT_LEVEL_SCORE)
        detail = f"{len(attributes)} MISP attribute(s) found" + (", IDS-flagged" if to_ids_hit else "")
        return ProviderVerdict(self.name, indicator, True, score, detail, {"attributes": attributes})

    async def get_context(self, indicator: Indicator) -> ProviderContext | None:
        if not self.configured or indicator.type not in self.supported_types:
            return None
        try:
            attributes = await self._search(indicator)
        except httpx.HTTPError:
            return None
        if not attributes:
            return None

        actors: list[ThreatActor] = []
        campaigns: list[Campaign] = []
        attack_patterns = []
        for attribute in attributes:
            event = attribute.get("Event")
            if not isinstance(event, dict):
                continue
            for tag in event.get("Tag", []) or []:
                tag_name = tag.get("name", "") if isinstance(tag, dict) else ""
                if not tag_name:
                    continue
                actor_or_campaign = from_misp_galaxy_tag(tag_name, source=self.name)
                if isinstance(actor_or_campaign, ThreatActor):
                    actors.append(actor_or_campaign)
                elif isinstance(actor_or_campaign, Campaign):
                    campaigns.append(actor_or_campaign)
                pattern = attack_from_misp_tag(tag_name, source=self.name)
                if pattern is not None:
                    attack_patterns.append(pattern)

        return ProviderContext(
            provider=self.name,
            threat_actors=tuple(actors),
            campaigns=tuple(campaigns),
            attack_patterns=tuple(attack_patterns),
            raw={"attributes": attributes},
        )
