from __future__ import annotations

import json

from threat_intel.context import AttackPatternRef, Campaign, ConfidenceFactor, ConfidenceScore, EnrichmentContext, ThreatActor
from threat_intel.context_sink import ContextSink
from threat_intel.models import EnrichmentResult, ProviderVerdict

from .conftest import domain, ip


def _context(indicator, correlated=()):
    verdict = ProviderVerdict("misp", indicator, True, 90.0, "hit", {})
    base = EnrichmentResult(indicator, (verdict,), True, 90.0)
    confidence = ConfidenceScore(48.0, (ConfidenceFactor("Source reliability", 40.0, "desc"),))
    return EnrichmentContext(
        indicator=indicator,
        base_result=base,
        threat_actors=(ThreatActor("APT28", ("Fancy Bear",), "misp"),),
        campaigns=(Campaign("Op X", (), "misp"),),
        attack_patterns=(AttackPatternRef("T1566.001", "Spearphish", "Initial Access", "misp"),),
        correlated_indicators=correlated,
        confidence=confidence,
        provider_contexts=(),
    )


async def test_write_produces_one_json_line_with_expected_fields(tmp_path):
    path = tmp_path / "context.jsonl"
    sink = ContextSink(path)
    indicator = ip("6.6.6.6")
    await sink.write(_context(indicator))

    lines = path.read_text().strip().splitlines()
    assert len(lines) == 1
    record = json.loads(lines[0])
    assert record["indicator_value"] == "6.6.6.6"
    assert record["threat_actors"][0]["name"] == "APT28"
    assert record["campaigns"][0]["name"] == "Op X"
    assert record["attack_patterns"][0]["technique_id"] == "T1566.001"
    assert record["confidence"]["total"] == 48.0


async def test_write_includes_correlated_indicators(tmp_path):
    path = tmp_path / "context.jsonl"
    sink = ContextSink(path)
    ind_a, ind_b = ip("1.1.1.1"), domain("evil.example.com")
    await sink.write(_context(ind_a, correlated=(ind_b,)))

    record = json.loads(path.read_text().strip())
    assert record["correlated_indicators"] == [{"type": "domain", "value": "evil.example.com"}]


async def test_write_appends_multiple_contexts(tmp_path):
    path = tmp_path / "context.jsonl"
    sink = ContextSink(path)
    await sink.write(_context(ip("1.1.1.1")))
    await sink.write(_context(ip("2.2.2.2")))

    lines = path.read_text().strip().splitlines()
    assert len(lines) == 2
