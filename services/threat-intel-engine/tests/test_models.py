from __future__ import annotations

from threat_intel.models import EnrichmentResult, ProviderVerdict

from .conftest import ip


def test_indicator_cache_key_includes_type_and_value():
    indicator = ip("1.2.3.4")
    assert indicator.cache_key == "ip:1.2.3.4"


def test_contributing_providers_excludes_errored_verdicts():
    indicator = ip()
    verdicts = (
        ProviderVerdict("a", indicator, True, 90.0, "hit", {}),
        ProviderVerdict("b", indicator, None, None, "failed", {}, error="timeout"),
    )
    result = EnrichmentResult(indicator, verdicts, True, 90.0)
    assert result.contributing_providers == ("a",)
