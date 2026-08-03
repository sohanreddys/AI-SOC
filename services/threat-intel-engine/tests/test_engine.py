from __future__ import annotations

from threat_intel.cache import TTLCache
from threat_intel.engine import EnrichmentEngine
from threat_intel.models import EnrichmentResult, IndicatorType, ProviderVerdict
from threat_intel.providers.base import ThreatIntelProvider

from .conftest import domain, ip, url


class FakeProvider(ThreatIntelProvider):
    def __init__(self, name: str, supported_types: frozenset, score: float | None = 50.0, raises: bool = False):
        self.name = name
        self.supported_types = supported_types
        self._score = score
        self._raises = raises
        self.calls = 0

    @property
    def configured(self) -> bool:
        return True

    async def lookup(self, indicator):
        self.calls += 1
        if self._raises:
            raise RuntimeError("boom")
        malicious = self._score is not None and self._score >= 50
        return ProviderVerdict(self.name, indicator, malicious, self._score, "test verdict", {})


async def test_only_capability_matching_providers_are_queried():
    ip_only = FakeProvider("ip-only", frozenset({IndicatorType.IP}))
    url_only = FakeProvider("url-only", frozenset({IndicatorType.URL}))
    engine = EnrichmentEngine([ip_only, url_only])

    await engine.enrich(ip(), use_cache=False)

    assert ip_only.calls == 1
    assert url_only.calls == 0


async def test_overall_score_is_the_max_across_providers_not_the_average():
    low = FakeProvider("low", frozenset({IndicatorType.IP}), score=10.0)
    high = FakeProvider("high", frozenset({IndicatorType.IP}), score=90.0)
    engine = EnrichmentEngine([low, high], score_threshold=50.0)

    result = await engine.enrich(ip(), use_cache=False)

    assert result.overall_score == 90.0
    assert result.overall_malicious is True


async def test_providers_with_no_score_are_excluded_from_aggregation():
    no_data = FakeProvider("no-data", frozenset({IndicatorType.IP}), score=None)
    engine = EnrichmentEngine([no_data], score_threshold=50.0)

    result = await engine.enrich(ip(), use_cache=False)

    assert result.overall_score == 0.0
    assert result.overall_malicious is False


# -- inconclusive vs. verified-clean -- see docs/ENTERPRISE_SECURITY_REVIEW.md §7:
# overall_score=0.0/overall_malicious=False must not be the same signal as
# "every provider was unconfigured or errored."


async def test_no_usable_scores_marks_result_inconclusive():
    no_data = FakeProvider("no-data", frozenset({IndicatorType.IP}), score=None)
    engine = EnrichmentEngine([no_data], score_threshold=50.0)

    result = await engine.enrich(ip(), use_cache=False)

    assert result.inconclusive is True
    assert result.overall_malicious is False  # still correctly not "confirmed malicious"


async def test_zero_applicable_providers_marks_result_inconclusive():
    url_only = FakeProvider("url-only", frozenset({IndicatorType.URL}))
    engine = EnrichmentEngine([url_only])  # no provider supports IP at all

    result = await engine.enrich(ip(), use_cache=False)

    assert result.verdicts == ()
    assert result.inconclusive is True


async def test_a_real_score_from_any_provider_makes_the_result_conclusive():
    no_data = FakeProvider("no-data", frozenset({IndicatorType.IP}), score=None)
    healthy = FakeProvider("healthy", frozenset({IndicatorType.IP}), score=10.0)
    engine = EnrichmentEngine([no_data, healthy], score_threshold=50.0)

    result = await engine.enrich(ip(), use_cache=False)

    # A low, non-malicious score is still a real, checked verdict --
    # inconclusive is specifically about "nothing was checked," not about
    # the malicious/clean outcome.
    assert result.inconclusive is False
    assert result.overall_malicious is False


async def test_all_providers_erroring_marks_result_inconclusive():
    crasher = FakeProvider("crasher", frozenset({IndicatorType.IP}), raises=True)
    engine = EnrichmentEngine([crasher])

    result = await engine.enrich(ip(), use_cache=False)

    assert result.inconclusive is True


async def test_a_crashing_provider_does_not_break_the_others():
    crasher = FakeProvider("crasher", frozenset({IndicatorType.IP}), raises=True)
    healthy = FakeProvider("healthy", frozenset({IndicatorType.IP}), score=75.0)
    engine = EnrichmentEngine([crasher, healthy])

    result = await engine.enrich(ip(), use_cache=False)

    provider_names = {v.provider for v in result.verdicts}
    assert provider_names == {"crasher", "healthy"}
    crasher_verdict = next(v for v in result.verdicts if v.provider == "crasher")
    assert crasher_verdict.error is not None
    assert result.overall_score == 75.0  # crasher's None score didn't poison the aggregate


async def test_cache_hit_avoids_a_second_provider_call():
    provider = FakeProvider("p", frozenset({IndicatorType.IP}), score=60.0)
    cache: TTLCache[EnrichmentResult] = TTLCache(ttl_seconds=60)
    engine = EnrichmentEngine([provider], cache=cache)

    await engine.enrich(ip("1.1.1.1"))
    await engine.enrich(ip("1.1.1.1"))

    assert provider.calls == 1


async def test_cache_bypass_always_calls_providers():
    provider = FakeProvider("p", frozenset({IndicatorType.IP}), score=60.0)
    cache: TTLCache[EnrichmentResult] = TTLCache(ttl_seconds=60)
    engine = EnrichmentEngine([provider], cache=cache)

    await engine.enrich(ip("1.1.1.1"), use_cache=False)
    await engine.enrich(ip("1.1.1.1"), use_cache=False)

    assert provider.calls == 2


async def test_different_indicators_are_cached_independently():
    provider = FakeProvider("p", frozenset({IndicatorType.IP}), score=60.0)
    cache: TTLCache[EnrichmentResult] = TTLCache(ttl_seconds=60)
    engine = EnrichmentEngine([provider], cache=cache)

    await engine.enrich(ip("1.1.1.1"))
    await engine.enrich(ip("2.2.2.2"))

    assert provider.calls == 2


async def test_enrich_many_runs_lookups_concurrently_and_preserves_order():
    ip_provider = FakeProvider("ip-p", frozenset({IndicatorType.IP}), score=10.0)
    url_provider = FakeProvider("url-p", frozenset({IndicatorType.URL}), score=20.0)
    domain_provider = FakeProvider("domain-p", frozenset({IndicatorType.DOMAIN}), score=30.0)
    engine = EnrichmentEngine([ip_provider, url_provider, domain_provider])

    indicators = [ip("1.1.1.1"), url("http://a.example.com/"), domain("b.example.com")]
    results = await engine.enrich_many(indicators, use_cache=False)

    assert [r.indicator.value for r in results] == [i.value for i in indicators]
