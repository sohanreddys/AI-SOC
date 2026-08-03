# OTX's signal is community "pulses" (threat-intel writeups referencing an
# indicator) rather than a vendor vote or a confidence percentage, so this
# provider normalizes differently again: each pulse referencing the
# indicator is treated as +10 score, capped at 100 — a documented,
# provider-specific choice, same as VirusTotal's vendor-ratio and
# AbuseIPDB's confidence score each being normalized their own way.
#
# `get_context()` reuses this same `/general` endpoint (via `_fetch()`,
# shared with `lookup()`) rather than a second API call: OTX's real
# response already carries each pulse's `adversary`/`attack_ids`/`tags`
# fields in `pulse_info.pulses[]` -- threat-actor and ATT&CK context this
# provider was already paying the rate-limit budget to fetch and simply
# wasn't reading before this expansion.

from __future__ import annotations

from typing import Any
from urllib.parse import quote

import httpx

from ..actor_mapping import from_otx_adversary
from ..attack_mapping import from_otx_attack_ids
from ..config import ProviderConfig
from ..context import ProviderContext
from ..models import Indicator, IndicatorType, ProviderVerdict
from ..rate_limiter import RateLimiter
from .base import ThreatIntelProvider

_DEFAULT_BASE_URL = "https://otx.alienvault.com/api/v1"
_SCORE_PER_PULSE = 10.0


class AlienVaultOTXProvider(ThreatIntelProvider):
    name = "alienvault_otx"
    supported_types = frozenset({IndicatorType.IP, IndicatorType.DOMAIN, IndicatorType.URL, IndicatorType.HASH})

    def __init__(self, config: ProviderConfig, client: httpx.AsyncClient | None = None) -> None:
        self._config = config
        self._client = client
        self._base_url = config.base_url or _DEFAULT_BASE_URL
        self._rate_limiter = RateLimiter(config.rate_limit.max_calls, config.rate_limit.period_seconds)

    @property
    def configured(self) -> bool:
        return bool(self._config.api_key)

    def _path_for(self, indicator: Indicator) -> str:
        if indicator.type is IndicatorType.IP:
            return f"/indicators/IPv4/{indicator.value}/general"
        if indicator.type is IndicatorType.DOMAIN:
            return f"/indicators/domain/{indicator.value}/general"
        if indicator.type is IndicatorType.URL:
            return f"/indicators/url/{quote(indicator.value, safe='')}/general"
        return f"/indicators/file/{indicator.value}/general"

    async def _fetch(self, indicator: Indicator) -> dict[str, Any]:
        await self._rate_limiter.acquire()
        client = self._client or httpx.AsyncClient(timeout=10.0)
        owns_client = self._client is None
        try:
            response = await client.get(
                f"{self._base_url}{self._path_for(indicator)}",
                headers={"X-OTX-API-KEY": self._config.api_key},
            )
            response.raise_for_status()
            return response.json()
        finally:
            if owns_client:
                await client.aclose()

    async def lookup(self, indicator: Indicator) -> ProviderVerdict:
        if not self.configured:
            return ProviderVerdict(self.name, indicator, None, None, "OTX API key not configured", {}, error="not configured")
        if indicator.type not in self.supported_types:
            return ProviderVerdict(self.name, indicator, None, None, "unsupported indicator type", {}, error="unsupported indicator type")

        try:
            data = await self._fetch(indicator)
        except httpx.HTTPError as exc:
            return ProviderVerdict(self.name, indicator, None, None, "request failed", {}, error=str(exc))

        pulse_count = data.get("pulse_info", {}).get("count", 0)
        score = min(100.0, pulse_count * _SCORE_PER_PULSE)
        malicious = pulse_count > 0
        detail = f"referenced by {pulse_count} threat pulse(s)"
        return ProviderVerdict(self.name, indicator, malicious, score, detail, data)

    async def get_context(self, indicator: Indicator) -> ProviderContext | None:
        if not self.configured or indicator.type not in self.supported_types:
            return None
        try:
            data = await self._fetch(indicator)
        except httpx.HTTPError:
            return None

        pulses = data.get("pulse_info", {}).get("pulses", []) or []
        if not pulses:
            return None

        actors = []
        attack_patterns = []
        for pulse in pulses:
            actor = from_otx_adversary(pulse.get("adversary"))
            if actor is not None:
                actors.append(actor)
            attack_patterns.extend(from_otx_attack_ids(pulse.get("attack_ids") or []))

        return ProviderContext(
            provider=self.name,
            threat_actors=tuple(actors),
            attack_patterns=tuple(attack_patterns),
            raw=data,
        )
