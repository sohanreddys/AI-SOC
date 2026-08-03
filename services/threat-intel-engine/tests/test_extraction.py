from __future__ import annotations

from threat_intel.extraction import extract_indicators
from threat_intel.models import IndicatorType


def test_extracts_structured_ip_field():
    indicators = extract_indicators({"remote_ip": "8.8.8.8"})
    assert (IndicatorType.IP, "8.8.8.8") in [(i.type, i.value) for i in indicators]


def test_excludes_private_ip_addresses():
    indicators = extract_indicators({"remote_ip": "192.168.1.5"})
    assert indicators == []


def test_excludes_loopback_ip():
    indicators = extract_indicators({"remote_ip": "127.0.0.1"})
    assert indicators == []


def test_never_treats_host_field_as_a_domain_indicator():
    # "host" is the monitored asset's own hostname (Phase 4's Detection
    # schema), never a remote indicator worth enriching.
    indicators = extract_indicators({"host": "macbook-air-01.local", "description": "no other content"})
    assert indicators == []


def test_extracts_url_from_description_text():
    indicators = extract_indicators({"description": "downloaded from http://evil.example.com/payload.exe"})
    values = [i.value for i in indicators if i.type == IndicatorType.URL]
    assert "http://evil.example.com/payload.exe" in values


def test_url_substring_is_not_double_counted_as_a_domain():
    indicators = extract_indicators({"description": "downloaded from http://evil.example.com/a.exe"})
    domains = [i.value for i in indicators if i.type == IndicatorType.DOMAIN]
    assert domains == []


def test_extracts_hash_from_description_text():
    md5 = "d41d8cd98f00b204e9800998ecf8427e"
    indicators = extract_indicators({"description": f"file hash {md5} matched"})
    values = [i.value for i in indicators if i.type == IndicatorType.HASH]
    assert md5 in values


def test_extracts_public_ip_from_free_text():
    indicators = extract_indicators({"description": "connection to 185.220.101.5 observed"})
    values = [i.value for i in indicators if i.type == IndicatorType.IP]
    assert "185.220.101.5" in values


def test_extracts_domain_from_structured_field():
    indicators = extract_indicators({"domain": "Bad-Domain.Example.Com"})
    values = [i.value for i in indicators if i.type == IndicatorType.DOMAIN]
    assert "bad-domain.example.com" in values  # normalized to lowercase


def test_extracts_from_evidence_list_of_dicts():
    payload = {"evidence": [{"summary": "beacon to 91.234.36.10 every 60s"}]}
    indicators = extract_indicators(payload)
    values = [i.value for i in indicators if i.type == IndicatorType.IP]
    assert "91.234.36.10" in values


def test_deduplicates_repeated_indicators_within_one_payload():
    payload = {"remote_ip": "8.8.8.8", "description": "seen again at 8.8.8.8"}
    indicators = extract_indicators(payload)
    ips = [i for i in indicators if i.type == IndicatorType.IP]
    assert len(ips) == 1


def test_empty_payload_yields_no_indicators():
    assert extract_indicators({}) == []
