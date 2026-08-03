from __future__ import annotations

from explainable_ai.mitre_explainer import explain_mitre_mapping


def test_curated_technique_gets_specific_narrative():
    mapping = [{"technique_id": "T1547.011", "technique_name": "Boot or Logon Autostart", "tactic": "Persistence", "confidence": "high"}]
    explanations = explain_mitre_mapping(mapping)
    assert len(explanations) == 1
    assert explanations[0].technique_id == "T1547.011"
    assert "LaunchAgents" in explanations[0].narrative or "login" in explanations[0].narrative


def test_unrecognized_technique_gets_generic_tactic_fallback():
    mapping = [{"technique_id": "T9999", "technique_name": "Made Up Technique", "tactic": "Collection", "confidence": "low"}]
    explanations = explain_mitre_mapping(mapping)
    assert explanations[0].technique_id == "T9999"
    assert "Collection" in explanations[0].narrative
    assert "T9999" in explanations[0].narrative


def test_empty_mapping_returns_empty_list():
    assert explain_mitre_mapping([]) == []


def test_all_curated_ids_produce_non_generic_narrative():
    from explainable_ai.mitre_explainer import _NARRATIVES

    for technique_id in _NARRATIVES:
        explanations = explain_mitre_mapping([{"technique_id": technique_id, "tactic": "x"}])
        assert "This technique falls under the" not in explanations[0].narrative
