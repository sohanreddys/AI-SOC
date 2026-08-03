# IP-reputation only — AbuseIPDB's whole API surface is abuse reports
# against IPv4/IPv6 addresses, so this is the one provider with a
# single-element `supported_types`. `abuseConfidenceScore` (0-100) is
# already the shape this project's ProviderVerdict.score wants, so no
# rescaling is needed beyond taking the number as-is.

from __future__ import annotations

import httpx

from ..config import ProviderConfig
from ..models import Indicator, IndicatorType, ProviderVerdict
from ..rate_limiter import RateLimiter
from .base import ThreatIntelProvider

_DEFAULT_BASE_URL = "https://api.abuseipdb.com/api/v2"
_MALICIOUS_THRESHOLD = 25  # AbuseIPDB's own documented "worth investigating" cutoff


class AbuseIPDBProvider(ThreatIntelProvider):
    name = "abuseipdb"
    supported_types = frozenset({IndicatorType.IP})

    def __init__(self, config: ProviderConfig, client: httpx.AsyncClient | None = None) -> None:
        self._config = config
        self._client = client
        self._base_url = config.base_url or _DEFAULT_BASE_URL
        self._rate_limiter = RateLimiter(config.rate_limit.max_calls, config.rate_limit.period_seconds)

    @property
    def configured(self) -> bool:
        return bool(self._config.api_key)

    async def lookup(self, indicator: Indicator) -> ProviderVerdict:
        if not self.configured:
            return ProviderVerdict(self.name, indicator, None, None, "AbuseIPDB API key not configured", {}, error="not configured")
        if indicator.type not in self.supported_types:
            return ProviderVerdict(self.name, indicator, None, None, "unsupported indicator type", {}, error="unsupported indicator type")

        await self._rate_limiter.acquire()
        client = self._client or httpx.AsyncClient(timeout=10.0)
        owns_client = self._client is None
        try:
            response = await client.get(
                f"{self._base_url}/check",
                params={"ipAddress": indicator.value, "maxAgeInDays": 90},
                headers={"Key": self._config.api_key, "Accept": "application/json"},
            )
            response.raise_for_status()
            data = response.json().get("data", {})
            score = float(data.get("abuseConfidenceScore", 0))
            malicious = score >= _MALICIOUS_THRESHOLD
            detail = f"confidence={score:.0f}% reports={data.get('totalReports', 0)} country={data.get('countryCode', '?')}"
            return ProviderVerdict(self.name, indicator, malicious, score, detail, data)
        except httpx.HTTPError as exc:
            return ProviderVerdict(self.name, indicator, None, None, "request failed", {}, error=str(exc))
        finally:
            if owns_client:
                await client.aclose()
