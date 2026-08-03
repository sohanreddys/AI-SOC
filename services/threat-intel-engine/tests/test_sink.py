from __future__ import annotations

import json

from threat_intel.models import EnrichmentResult, ProviderVerdict
from threat_intel.sink import EnrichmentSink

from .conftest import ip


async def test_write_produces_one_json_line_with_expected_fields(tmp_path):
    path = tmp_path / "enrichments.jsonl"
    sink = EnrichmentSink(path)
    indicator = ip("6.6.6.6")
    result = EnrichmentResult(
        indicator=indicator,
        verdicts=(ProviderVerdict("abuseipdb", indicator, True, 80.0, "confidence=80%", {}),),
        overall_malicious=True,
        overall_score=80.0,
    )

    await sink.write(result)

    lines = path.read_text().strip().splitlines()
    assert len(lines) == 1
    record = json.loads(lines[0])
    assert record["indicator_type"] == "ip"
    assert record["indicator_value"] == "6.6.6.6"
    assert record["overall_malicious"] is True
    assert record["verdicts"][0]["provider"] == "abuseipdb"


async def test_write_appends_multiple_results(tmp_path):
    path = tmp_path / "enrichments.jsonl"
    sink = EnrichmentSink(path)
    for value in ("1.1.1.1", "2.2.2.2"):
        indicator = ip(value)
        result = EnrichmentResult(indicator, (), False, 0.0)
        await sink.write(result)

    lines = path.read_text().strip().splitlines()
    assert len(lines) == 2
