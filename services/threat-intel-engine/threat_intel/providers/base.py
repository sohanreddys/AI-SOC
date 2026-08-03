# Capability-based dispatch: a provider declares which indicator types it
# can answer for via `supported_types`, and EnrichmentEngine only ever asks
# providers that declare support for the indicator it's enriching (see
# engine.py) — an unsupported combination is never even attempted, rather
# than producing an "unsupported" verdict that would just be noise in
# every result. `configured` lets a provider report "I could theoretically
# answer this but I have no API key" as a distinct, honest state from
# "I answered and found nothing" — the same graceful-degradation contract
# used by every channel in alert-engine.

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import TYPE_CHECKING

from ..models import Indicator, IndicatorType, ProviderVerdict

if TYPE_CHECKING:
    from ..context import ProviderContext


class ThreatIntelProvider(ABC):
    name: str
    supported_types: frozenset[IndicatorType]

    @property
    @abstractmethod
    def configured(self) -> bool:
        raise NotImplementedError

    @abstractmethod
    async def lookup(self, indicator: Indicator) -> ProviderVerdict:
        raise NotImplementedError

    async def get_context(self, indicator: Indicator) -> "ProviderContext | None":
        """Optional: threat-actor/campaign/ATT&CK/related-indicator
        context, for sources that carry it (TAXII, MISP, OpenCTI, and
        AlienVault OTX's pulse metadata). Default is "no context
        available" so the original score-only providers (AbuseIPDB,
        VirusTotal, URLHaus, OpenPhish) need zero changes — this is a
        strictly additive hook, not a new requirement on every provider.
        `ContextualEnrichmentEngine` (see context_engine.py) is the only
        caller."""
        return None
