# Wraps the existing `EnrichmentEngine` (unchanged) with everything the
# new context-capable sources add: threat-actor/campaign/ATT&CK context,
# IOC correlation across a batch, and a confidence score — producing an
# `EnrichmentContext` per indicator without ever touching
# `EnrichmentResult`'s own contract (see context.py's own docstring on
# why that boundary matters: `storage-layer`/`feature-store` already
# depend on it).
#
# Design decision — threat-actor/campaign context from different
# providers is concatenated, never merged/deduplicated across sources:
# the same posture `models.py`'s `ProviderVerdict` already takes for
# malicious/score verdicts (never blend provenance away) — if MISP and
# TAXII both say "APT28," that's two independent corroborating
# observations `confidence.py`/`correlation.py` want to see as two data
# points, not one.

from __future__ import annotations

import asyncio
import dataclasses
import logging

from .attack_mapping import dedupe_attack_patterns
from .confidence import score_confidence
from .context import EnrichmentContext, ProviderContext
from .correlation import correlate_indicators
from .engine import EnrichmentEngine
from .models import Indicator
from .providers.base import ThreatIntelProvider

logger = logging.getLogger(__name__)


class ContextualEnrichmentEngine:
    def __init__(self, engine: EnrichmentEngine, providers: list[ThreatIntelProvider]) -> None:
        self._engine = engine
        self._providers = providers

    async def enrich_with_context(self, indicator: Indicator, use_cache: bool = True) -> EnrichmentContext:
        base_result = await self._engine.enrich(indicator, use_cache=use_cache)
        provider_contexts = await self._gather_contexts(indicator)

        actors = tuple(actor for ctx in provider_contexts for actor in ctx.threat_actors)
        campaigns = tuple(campaign for ctx in provider_contexts for campaign in ctx.campaigns)
        attack_patterns = tuple(
            dedupe_attack_patterns([ap for ctx in provider_contexts for ap in ctx.attack_patterns])
        )
        confidence = score_confidence(base_result, provider_contexts)

        return EnrichmentContext(
            indicator=indicator,
            base_result=base_result,
            threat_actors=actors,
            campaigns=campaigns,
            attack_patterns=attack_patterns,
            correlated_indicators=(),
            confidence=confidence,
            provider_contexts=tuple(provider_contexts),
        )

    async def enrich_many_with_context(self, indicators: list[Indicator], use_cache: bool = True) -> list[EnrichmentContext]:
        contexts = list(await asyncio.gather(*(self.enrich_with_context(i, use_cache=use_cache) for i in indicators)))

        contexts_by_indicator = {c.indicator: list(c.provider_contexts) for c in contexts}
        clusters = correlate_indicators(contexts_by_indicator)
        correlated_map: dict[Indicator, tuple[Indicator, ...]] = {}
        for cluster in clusters:
            for member in cluster.indicators:
                correlated_map[member] = tuple(i for i in cluster.indicators if i != member)

        return [
            dataclasses.replace(c, correlated_indicators=correlated_map.get(c.indicator, ()))
            for c in contexts
        ]

    async def _gather_contexts(self, indicator: Indicator) -> list[ProviderContext]:
        applicable = [p for p in self._providers if indicator.type in p.supported_types]
        results = await asyncio.gather(*(self._safe_get_context(p, indicator) for p in applicable))
        return [r for r in results if r is not None]

    async def _safe_get_context(self, provider: ThreatIntelProvider, indicator: Indicator) -> ProviderContext | None:
        try:
            return await provider.get_context(indicator)
        except Exception:  # a provider bug must never take down context gathering for the others
            logger.exception("%s: unhandled error getting context for %s", provider.name, indicator.value)
            return None
