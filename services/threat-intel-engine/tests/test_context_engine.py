from __future__ import annotations

from threat_intel.context import ProviderContext, ThreatActor
from threat_intel.context_engine import ContextualEnrichmentEngine
from threat_intel.engine import EnrichmentEngine
from threat_intel.models import IndicatorType, ProviderVerdict
from threat_intel.providers.base import ThreatIntelProvider

from .conftest import domain, ip


class _FakeProvider(ThreatIntelProvider):
    def __init__(self, name: str, types: frozenset[IndicatorType], score: float, context_by_type: dict | None = None, raises: bool = False) -> None:
        self.name = name
        self.supported_types = types
        self._score = score
        self._context_by_type = context_by_type or {}
        self._raises = raises

    @property
    def configured(self) -> bool:
        return True

    async def lookup(self, indicator):
        return ProviderVerdict(self.name, indicator, self._score > 0, self._score, "detail", {})

    async def get_context(self, indicator):
        if self._raises:
            raise RuntimeError("boom")
        return self._context_by_type.get(indicator.type)


async def test_enrich_with_context_combines_base_result_and_context():
    provider = _FakeProvider(
        "misp", frozenset({IndicatorType.IP}), 90.0,
        {IndicatorType.IP: ProviderContext("misp", threat_actors=(ThreatActor("APT28", (), "misp"),))},
    )
    engine = EnrichmentEngine([provider])
    ctx_engine = ContextualEnrichmentEngine(engine, [provider])

    result = await ctx_engine.enrich_with_context(ip())
    assert result.base_result.overall_score == 90.0
    assert result.threat_actors[0].name == "APT28"
    assert result.confidence.total > 0
    assert result.correlated_indicators == ()  # single-indicator lookup, nothing to correlate against


async def test_get_context_error_does_not_break_enrichment():
    provider = _FakeProvider("misp", frozenset({IndicatorType.IP}), 90.0, raises=True)
    engine = EnrichmentEngine([provider])
    ctx_engine = ContextualEnrichmentEngine(engine, [provider])

    result = await ctx_engine.enrich_with_context(ip())
    assert result.base_result.overall_score == 90.0  # base enrichment still worked
    assert result.threat_actors == ()
    assert result.provider_contexts == ()


async def test_enrich_many_with_context_correlates_across_the_batch():
    provider_ip = _FakeProvider(
        "misp", frozenset({IndicatorType.IP}), 80.0,
        {IndicatorType.IP: ProviderContext("misp", threat_actors=(ThreatActor("APT28", ("Fancy Bear",), "misp"),))},
    )
    provider_domain = _FakeProvider(
        "taxii", frozenset({IndicatorType.DOMAIN}), 70.0,
        {IndicatorType.DOMAIN: ProviderContext("taxii", threat_actors=(ThreatActor("Fancy Bear", (), "taxii"),))},
    )
    providers = [provider_ip, provider_domain]
    engine = EnrichmentEngine(providers)
    ctx_engine = ContextualEnrichmentEngine(engine, providers)

    ind_a, ind_b = ip("1.2.3.4"), domain("evil.example.com")
    results = await ctx_engine.enrich_many_with_context([ind_a, ind_b])
    by_indicator = {r.indicator: r for r in results}
    assert ind_b in by_indicator[ind_a].correlated_indicators
    assert ind_a in by_indicator[ind_b].correlated_indicators


async def test_enrich_many_with_context_no_correlation_when_unrelated():
    provider = _FakeProvider("misp", frozenset({IndicatorType.IP}), 50.0, {IndicatorType.IP: None})
    engine = EnrichmentEngine([provider])
    ctx_engine = ContextualEnrichmentEngine(engine, [provider])

    ind_a, ind_b = ip("1.1.1.1"), ip("2.2.2.2")
    results = await ctx_engine.enrich_many_with_context([ind_a, ind_b])
    assert all(r.correlated_indicators == () for r in results)


async def test_provider_not_applicable_to_indicator_type_is_skipped():
    provider = _FakeProvider("misp", frozenset({IndicatorType.DOMAIN}), 50.0)
    engine = EnrichmentEngine([provider])
    ctx_engine = ContextualEnrichmentEngine(engine, [provider])
    result = await ctx_engine.enrich_with_context(ip())  # provider only supports DOMAIN
    assert result.provider_contexts == ()
