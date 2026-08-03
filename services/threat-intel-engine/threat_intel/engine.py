# One indicator in, N concurrent provider calls out, one aggregated result
# back — capability filtering (only providers that declare support for
# this indicator type get asked) plus the cache mean a lookup for an
# indicator type only two of five providers cover, that's already cached,
# costs zero network calls; a cold lookup for a type all providers cover
# costs one round-trip per provider, run concurrently via asyncio.gather
# rather than sequentially.
#
# Aggregation uses max(), not average: threat-intel convention is
# "most-severe-signal-wins" — a single confirmed hit from URLHaus (a feed
# of nothing but confirmed malware URLs) is meaningful evidence even if
# three other providers have no data on the indicator at all. Averaging
# would let "no data" from most providers dilute one strong, correct
# signal into a false negative.

from __future__ import annotations

import asyncio
import logging

from .cache import TTLCache
from .models import EnrichmentResult, Indicator, ProviderVerdict
from .providers.base import ThreatIntelProvider

logger = logging.getLogger(__name__)


class EnrichmentEngine:
    def __init__(
        self,
        providers: list[ThreatIntelProvider],
        cache: TTLCache[EnrichmentResult] | None = None,
        score_threshold: float = 50.0,
    ) -> None:
        self._providers = providers
        self._cache = cache
        self._threshold = score_threshold

    async def enrich(self, indicator: Indicator, use_cache: bool = True) -> EnrichmentResult:
        if use_cache and self._cache is not None:
            cached = self._cache.get(indicator.cache_key)
            if cached is not None:
                return cached

        applicable = [p for p in self._providers if indicator.type in p.supported_types]
        verdicts = await asyncio.gather(*(self._safe_lookup(provider, indicator) for provider in applicable))
        result = self._aggregate(indicator, list(verdicts))

        if use_cache and self._cache is not None:
            self._cache.set(indicator.cache_key, result)
        return result

    async def enrich_many(self, indicators: list[Indicator], use_cache: bool = True) -> list[EnrichmentResult]:
        return list(await asyncio.gather(*(self.enrich(i, use_cache=use_cache) for i in indicators)))

    async def _safe_lookup(self, provider: ThreatIntelProvider, indicator: Indicator) -> ProviderVerdict:
        try:
            return await provider.lookup(indicator)
        except Exception as exc:  # a provider bug must never take down enrichment for the other providers
            logger.exception("%s: unhandled error looking up %s", provider.name, indicator.value)
            return ProviderVerdict(provider.name, indicator, None, None, "unhandled provider error", {}, error=str(exc))

    def _aggregate(self, indicator: Indicator, verdicts: list[ProviderVerdict]) -> EnrichmentResult:
        scores = [v.score for v in verdicts if v.score is not None]
        overall_score = max(scores) if scores else 0.0
        overall_malicious = overall_score >= self._threshold
        # inconclusive=True whenever no provider actually returned a
        # usable score -- every applicable provider was unconfigured,
        # errored, or there were no applicable providers for this
        # indicator type at all. Without this distinction,
        # overall_score=0.0 looks identical to "verified clean," which
        # means a misconfiguration (e.g. every API key silently unset)
        # produces a false all-clear rather than a visible gap. See
        # EnrichmentResult's own docstring and
        # docs/ENTERPRISE_SECURITY_REVIEW.md §7.
        inconclusive = len(scores) == 0
        return EnrichmentResult(
            indicator=indicator,
            verdicts=tuple(verdicts),
            overall_malicious=overall_malicious,
            overall_score=overall_score,
            inconclusive=inconclusive,
        )
