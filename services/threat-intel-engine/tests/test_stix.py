from __future__ import annotations

from threat_intel.models import Indicator, IndicatorType
from threat_intel.stix import (
    attack_pattern_technique_id,
    new_stix_id,
    objects_by_id,
    objects_by_type,
    parse_stix_bundle,
    parse_stix_pattern,
    relationships_from_bundle,
    to_stix_bundle,
    to_stix_indicator,
)

from .conftest import domain, file_hash, ip, url


def test_new_stix_id_has_correct_prefix():
    stix_id = new_stix_id("indicator")
    assert stix_id.startswith("indicator--")


def test_to_stix_indicator_ip_pattern():
    obj = to_stix_indicator(ip("1.2.3.4"))
    assert obj["type"] == "indicator"
    assert obj["pattern"] == "[ipv4-addr:value = '1.2.3.4']"
    assert obj["pattern_type"] == "stix"


def test_to_stix_indicator_ipv6_pattern():
    obj = to_stix_indicator(Indicator(IndicatorType.IP, "::1"))
    assert obj["pattern"] == "[ipv6-addr:value = '::1']"


def test_to_stix_indicator_domain_pattern():
    obj = to_stix_indicator(domain("evil.example.com"))
    assert obj["pattern"] == "[domain-name:value = 'evil.example.com']"


def test_to_stix_indicator_url_pattern_escapes_quotes():
    obj = to_stix_indicator(url("http://evil.example.com/a'b"))
    assert "\\'" in obj["pattern"]


def test_to_stix_indicator_hash_pattern_picks_algo_by_length():
    md5 = to_stix_indicator(file_hash("a" * 32))
    sha1 = to_stix_indicator(file_hash("b" * 40))
    sha256 = to_stix_indicator(file_hash("c" * 64))
    assert "MD5" in md5["pattern"]
    assert "SHA-1" in sha1["pattern"]
    assert "SHA-256" in sha256["pattern"]


def test_to_stix_indicator_confidence_is_clamped():
    obj = to_stix_indicator(ip(), confidence=150)
    assert obj["confidence"] == 100
    obj2 = to_stix_indicator(ip(), confidence=-10)
    assert obj2["confidence"] == 0


def test_round_trip_pattern_recovery():
    for indicator in [ip("9.9.9.9"), domain("bad.example.com"), url("http://x.example.com/y"), file_hash("d" * 64)]:
        obj = to_stix_indicator(indicator)
        recovered = parse_stix_pattern(obj["pattern"])
        assert recovered == indicator


def test_parse_stix_pattern_with_trailing_qualifier():
    result = parse_stix_pattern("[ipv4-addr:value = '1.2.3.4'] REPEATS 1 TIMES")
    assert result == ip("1.2.3.4")


def test_parse_stix_pattern_rejects_compound_expression():
    # Must not silently match only the leading fragment of an AND/OR/
    # FOLLOWEDBY compound pattern -- see stix.py's own docstring.
    assert parse_stix_pattern("[ipv4-addr:value = '1.2.3.4'] AND [domain-name:value = 'x.com']") is None
    assert parse_stix_pattern("[ipv4-addr:value = '1.2.3.4'] OR [domain-name:value = 'x.com']") is None
    assert parse_stix_pattern("[ipv4-addr:value = '1.2.3.4'] FOLLOWEDBY [url:value = 'http://x']") is None


def test_parse_stix_pattern_rejects_garbage():
    assert parse_stix_pattern("not a stix pattern") is None
    assert parse_stix_pattern("") is None


def test_parse_stix_pattern_unsupported_object_type_returns_none():
    assert parse_stix_pattern("[mac-addr:value = 'aa:bb:cc:dd:ee:ff']") is None


def test_to_stix_bundle_wraps_objects():
    obj = to_stix_indicator(ip())
    bundle = to_stix_bundle([obj])
    assert bundle["type"] == "bundle"
    assert bundle["objects"] == [obj]


def test_parse_stix_bundle_filters_non_dict_objects():
    bundle = {"objects": [{"type": "indicator"}, "not-a-dict", 42]}
    result = parse_stix_bundle(bundle)
    assert result == [{"type": "indicator"}]


def test_parse_stix_bundle_missing_objects_key_returns_empty():
    assert parse_stix_bundle({}) == []


def test_attack_pattern_technique_id_extracts_mitre_reference():
    obj = {
        "external_references": [
            {"source_name": "some-other-source", "external_id": "X999"},
            {"source_name": "mitre-attack", "external_id": "T1566.001"},
        ]
    }
    assert attack_pattern_technique_id(obj) == "T1566.001"


def test_attack_pattern_technique_id_missing_reference_returns_none():
    assert attack_pattern_technique_id({"external_references": []}) is None
    assert attack_pattern_technique_id({}) is None


def test_objects_by_type_and_by_id():
    objects = [{"id": "a--1", "type": "indicator"}, {"id": "b--2", "type": "threat-actor"}]
    assert objects_by_type(objects, "indicator") == [objects[0]]
    assert objects_by_id(objects) == {"a--1": objects[0], "b--2": objects[1]}


def test_relationships_from_bundle():
    objects = [{"type": "indicator"}, {"type": "relationship", "id": "r1"}]
    assert relationships_from_bundle(objects) == [objects[1]]
