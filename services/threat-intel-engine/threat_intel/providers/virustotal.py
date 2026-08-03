# The only provider covering all four indicator types, because VirusTotal
# itself has one endpoint family per type sharing a common response shape
# (`data.attributes.last_analysis_stats`) — a vendor-count vote, not a
# single confidence score, so this provider does its own normalization:
# score = 100 * malicious / total_engines_that_returned_a_verdict.

from __future__ import annotations

import base64

import httpx

from ..config import ProviderConfig
from ..models import Indicator, IndicatorType, ProviderVerdict
from ..rate_limiter import RateLimiter
from .base import ThreatIntelProvider

_DEFAULT_BASE_URL = "https://www.virustotal.com/api/v3"


def _url_id(url: str) -> str:
    return base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")


class VirusTotalProvider(ThreatIntelProvider):
    name = "virustotal"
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
            return f"/ip_addresses/{indicator.value}"
        if indicator.type is IndicatorType.DOMAIN:
            return f"/domains/{indicator.value}"
        if indicator.type is IndicatorType.URL:
            return f"/urls/{_url_id(indicator.value)}"
        return f"/files/{indicator.value}"

    async def lookup(self, indicator: Indicator) -> ProviderVerdict:
        if not self.configured:
            return ProviderVerdict(self.name, indicator, None, None, "VirusTotal API key not configured", {}, error="not configured")
        if indicator.type not in self.supported_types:
            return ProviderVerdict(self.name, indicator, None, None, "unsupported indicator type", {}, error="unsupported indicator type")

        await self._rate_limiter.acquire()
        client = self._client or httpx.AsyncClient(timeout=10.0)
        owns_client = self._client is None
        try:
            response = await client.get(
                f"{self._base_url}{self._path_for(indicator)}",
                headers={"x-apikey": self._config.api_key},
            )
            if response.status_code == 404:
                return ProviderVerdict(self.name, indicator, False, 0.0, "no VirusTotal record found", {})
            response.raise_for_status()
            attributes = response.json().get("data", {}).get("attributes", {})
            stats = attributes.get("last_analysis_stats", {})
            total = sum(stats.values()) or 1
            malicious_count = stats.get("malicious", 0)
            score = 100.0 * malicious_count / total
            malicious = malicious_count > 0
            detail = f"{malicious_count}/{total} engines flagged malicious"
            return ProviderVerdict(self.name, indicator, malicious, score, detail, {"attributes": attributes})
        except httpx.HTTPError as exc:
            return ProviderVerdict(self.name, indicator, None, None, "request failed", {}, error=str(exc))
        finally:
            if owns_client:
                await client.aclose()
