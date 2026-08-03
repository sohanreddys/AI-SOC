# abuse.ch now requires a free Auth-Key on every URLHaus API request
# (verified live: an unauthenticated POST to /v1/url/ returns a real
# 401 {"error": "Unauthorized"} — abuse.ch tightened this after this
# provider was first written expecting a keyless endpoint, which is
# exactly the kind of drift a real integration has to handle rather than
# assume away). So `configured` mirrors AbuseIPDB/VirusTotal/OTX: false
# without a key, not the "always available" shape a truly keyless source
# gets. Unlike OpenPhish's pulled feed, URLHaus exposes real per-indicator
# POST lookup endpoints for both URLs and file hashes, so this provider is
# query-based like AbuseIPDB/VirusTotal/OTX rather than feed-based.
# `query_status: "ok"` means "this is a confirmed entry in URLHaus" — since
# URLHaus only contains confirmed malware distribution URLs/payloads, a hit
# is a strong, binary signal (score 100), not a graded one.

from __future__ import annotations

import httpx

from ..config import ProviderConfig
from ..models import Indicator, IndicatorType, ProviderVerdict
from ..rate_limiter import RateLimiter
from .base import ThreatIntelProvider

_DEFAULT_BASE_URL = "https://urlhaus-api.abuse.ch/v1"


class URLHausProvider(ThreatIntelProvider):
    name = "urlhaus"
    supported_types = frozenset({IndicatorType.URL, IndicatorType.HASH})

    def __init__(self, config: ProviderConfig, client: httpx.AsyncClient | None = None) -> None:
        self._config = config
        self._client = client
        self._base_url = config.base_url or _DEFAULT_BASE_URL
        self._rate_limiter = RateLimiter(config.rate_limit.max_calls, config.rate_limit.period_seconds)

    @property
    def configured(self) -> bool:
        return bool(self._config.api_key)

    def _request_for(self, indicator: Indicator) -> tuple[str, dict[str, str]] | None:
        if indicator.type is IndicatorType.URL:
            return "/url/", {"url": indicator.value}
        # URLHaus's /payload/ endpoint only accepts md5_hash (32 hex
        # chars) or sha256_hash (64) -- there is no SHA1 lookup at all.
        # This used to fall through to `else: "md5_hash"` for anything
        # that wasn't exactly 64 chars, which silently POSTed a 40-char
        # SHA1 value as if it were an MD5 hash -- URLHaus can never match
        # that against a real MD5 record, so every SHA1 lookup got a
        # false "not found in URLHaus" instead of an honest "unsupported."
        # See docs/ENTERPRISE_SECURITY_REVIEW.md §7.
        length = len(indicator.value)
        if length == 64:
            return "/payload/", {"sha256_hash": indicator.value}
        if length == 32:
            return "/payload/", {"md5_hash": indicator.value}
        return None

    async def lookup(self, indicator: Indicator) -> ProviderVerdict:
        if not self.configured:
            return ProviderVerdict(self.name, indicator, None, None, "URLHaus Auth-Key not configured", {}, error="not configured")
        if indicator.type not in self.supported_types:
            return ProviderVerdict(self.name, indicator, None, None, "unsupported indicator type", {}, error="unsupported indicator type")

        request = self._request_for(indicator)
        if request is None:
            return ProviderVerdict(
                self.name,
                indicator,
                None,
                None,
                f"URLHaus only supports MD5 (32-char) or SHA256 (64-char) hash lookups, "
                f"got a {len(indicator.value)}-char value",
                {},
                error="unsupported hash length",
            )

        await self._rate_limiter.acquire()
        path, form = request
        headers = {"Auth-Key": self._config.api_key}
        client = self._client or httpx.AsyncClient(timeout=10.0)
        owns_client = self._client is None
        try:
            response = await client.post(f"{self._base_url}{path}", data=form, headers=headers)
            response.raise_for_status()
            data = response.json()
            found = data.get("query_status") == "ok"
            score = 100.0 if found else 0.0
            if found:
                detail = f"confirmed in URLHaus — threat={data.get('threat', '?')} status={data.get('url_status', data.get('file_type', '?'))}"
            else:
                detail = "not found in URLHaus"
            return ProviderVerdict(self.name, indicator, found, score, detail, data)
        except httpx.HTTPError as exc:
            return ProviderVerdict(self.name, indicator, None, None, "request failed", {}, error=str(exc))
        finally:
            if owns_client:
                await client.aclose()
