from __future__ import annotations

from threat_intel.attack_mapping import (
    dedupe_attack_patterns,
    from_misp_galaxy_tag,
    from_opencti_attack_pattern,
    from_otx_attack_ids,
    from_stix_attack_pattern,
)
from threat_intel.context import AttackPatternRef


def test_from_stix_attack_pattern_extracts_technique_and_tactic():
    obj = {
        "type": "attack-pattern",
        "name": "Spearphishing Attachment",
        "external_references": [{"source_name": "mitre-attack", "external_id": "T1566.001"}],
        "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "initial-access"}],
    }
    ref = from_stix_attack_pattern(obj, "taxii")
    assert ref.technique_id == "T1566.001"
    assert ref.tactic == "Initial Access"
    assert ref.source == "taxii"


def test_from_stix_attack_pattern_no_mitre_reference_returns_none():
    assert from_stix_attack_pattern({"type": "attack-pattern"}, "taxii") is None


def test_from_misp_galaxy_tag_extracts_technique_id():
    tag = 'misp-galaxy:mitre-attack-pattern="Spearphishing Attachment - T1566.001"'
    ref = from_misp_galaxy_tag(tag)
    assert ref.technique_id == "T1566.001"
    assert ref.technique_name == "Spearphishing Attachment"
    assert ref.source == "misp"


def test_from_misp_galaxy_tag_ignores_non_attack_tags():
    assert from_misp_galaxy_tag('misp-galaxy:threat-actor="APT28"') is None
    assert from_misp_galaxy_tag("tlp:white") is None


def test_from_opencti_attack_pattern_flat_kill_chain():
    node = {"name": "Phishing", "x_mitre_id": "T1566", "killChainPhases": [{"phase_name": "initial-access"}]}
    ref = from_opencti_attack_pattern(node)
    assert ref.technique_id == "T1566"
    assert ref.tactic == "Initial Access"


def test_from_opencti_attack_pattern_edges_kill_chain():
    node = {"name": "Phishing", "x_mitre_id": "T1566", "killChainPhases": {"edges": [{"node": {"phase_name": "initial-access"}}]}}
    ref = from_opencti_attack_pattern(node)
    assert ref.tactic == "Initial Access"


def test_from_opencti_attack_pattern_no_mitre_id_returns_none():
    assert from_opencti_attack_pattern({"name": "x"}) is None


def test_from_otx_attack_ids_filters_invalid_entries():
    ids = [{"id": "T1566", "name": "Phishing"}, {"id": "not-a-technique"}, "not-a-dict"]
    refs = from_otx_attack_ids(ids)
    assert len(refs) == 1
    assert refs[0].technique_id == "T1566"


def test_from_otx_attack_ids_empty_input():
    assert from_otx_attack_ids([]) == []
    assert from_otx_attack_ids(None) == []


def test_dedupe_attack_patterns_keeps_one_per_technique_source_pair():
    refs = [
        AttackPatternRef("T1566", "Phishing", "", "misp"),
        AttackPatternRef("T1566", "Phishing", "", "misp"),  # exact dup
        AttackPatternRef("T1566", "Phishing", "", "taxii"),  # same technique, different source -- kept
    ]
    deduped = dedupe_attack_patterns(refs)
    assert len(deduped) == 2
    assert {(r.technique_id, r.source) for r in deduped} == {("T1566", "misp"), ("T1566", "taxii")}
