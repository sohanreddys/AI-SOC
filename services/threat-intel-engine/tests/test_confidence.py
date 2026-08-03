from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

from threat_intel.confidence import score_confidence
from threat_intel.context import ProviderContext
from threat_intel.models import EnrichmentResult, ProviderVerdict

from .conftest import ip


def _verdict(provider: str, score: float, *, error: str | None = None, queried_at: str | None = None) -> ProviderVerdict:
    kwargs = {}
    if queried_at is not None:
        kwargs["queried_at"] = queried_at
    return ProviderVerdict(provider, ip(), score is not None and score > 0, score, "detail", {}, error=error, **kwargs)


def test_no_usable_data_yields_zero_confidence_with_explanation():
    result = EnrichmentResult(ip(), verdicts=(_verdict("misp", None, error="not configured"),), overall_malicious=False, overall_score=0.0, inconclusive=True)
    score = score_confidence(result, [])
    assert score.total == 0.0
    assert "No usable data" in score.factors[0].name


def test_single_source_uses_its_reliability_as_base():
    result = EnrichmentResult(ip(), verdicts=(_verdict("urlhaus", 100.0),), overall_malicious=True, overall_score=100.0)
    score = score_confidence(result, [])
    assert score.total == 40.0  # urlhaus's reliability weight


def test_unknown_provider_uses_default_reliability():
    result = EnrichmentResult(ip(), verdicts=(_verdict("some_new_provider", 100.0),), overall_malicious=True, overall_score=100.0)
    score = score_confidence(result, [])
    assert score.total == 15.0


def test_multi_source_corroboration_adds_bonus():
    result = EnrichmentResult(
        ip(),
        verdicts=(_verdict("urlhaus", 100.0), _verdict("virustotal", 60.0)),
        overall_malicious=True,
        overall_score=100.0,
    )
    score = score_confidence(result, [])
    assert score.total == 40.0 + 8.0  # urlhaus base + one extra corroborating source


def test_corroboration_bonus_is_capped():
    verdicts = tuple(_verdict(f"provider{i}", 50.0) for i in range(10))
    result = EnrichmentResult(ip(), verdicts=verdicts, overall_malicious=True, overall_score=50.0)
    score = score_confidence(result, [])
    corroboration_factor = next(f for f in score.factors if f.name == "Multi-source corroboration")
    assert corroboration_factor.points == 32.0  # capped


def test_native_confidence_adds_a_bonus():
    result = EnrichmentResult(ip(), verdicts=(_verdict("misp", 90.0),), overall_malicious=True, overall_score=90.0)
    ctx = ProviderContext("misp", native_confidence=80.0)
    score = score_confidence(result, [ctx])
    native_factor = next(f for f in score.factors if "reported confidence" in f.name)
    assert native_factor.points == 16.0  # 80 * 0.2


def test_errored_verdicts_do_not_count_as_contributing():
    result = EnrichmentResult(
        ip(),
        verdicts=(_verdict("urlhaus", 100.0), _verdict("virustotal", None, error="request failed")),
        overall_malicious=True,
        overall_score=100.0,
    )
    score = score_confidence(result, [])
    assert score.total == 40.0  # only urlhaus counted, no corroboration bonus


def test_aging_intelligence_reduces_confidence():
    old_ts = (datetime.now(timezone.utc) - timedelta(days=60)).isoformat()
    result = EnrichmentResult(ip(), verdicts=(_verdict("urlhaus", 100.0, queried_at=old_ts),), overall_malicious=True, overall_score=100.0)
    score = score_confidence(result, [], now=time.time())
    assert score.total < 40.0
    assert any("Aging intelligence" in f.name for f in score.factors)


def test_recent_intelligence_gets_no_aging_penalty():
    result = EnrichmentResult(ip(), verdicts=(_verdict("urlhaus", 100.0),), overall_malicious=True, overall_score=100.0)
    score = score_confidence(result, [], now=time.time())
    assert not any("Aging intelligence" in f.name for f in score.factors)


def test_total_is_bounded_0_to_100():
    result = EnrichmentResult(ip(), verdicts=(_verdict("urlhaus", 100.0), _verdict("misp", 90.0)), overall_malicious=True, overall_score=100.0)
    ctx = ProviderContext("misp", native_confidence=100.0)
    score = score_confidence(result, [ctx, ctx, ctx])
    assert 0.0 <= score.total <= 100.0
