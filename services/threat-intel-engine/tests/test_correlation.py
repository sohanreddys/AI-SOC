from __future__ import annotations

from threat_intel.context import AttackPatternRef, Campaign, ProviderContext, ThreatActor
from threat_intel.correlation import correlate_indicators

from .conftest import domain, file_hash, ip


def test_shared_threat_actor_correlates_two_indicators():
    ind_a, ind_b = ip("1.1.1.1"), domain("evil.example.com")
    ctx_a = ProviderContext("misp", threat_actors=(ThreatActor("APT28", ("Fancy Bear",), "misp"),))
    ctx_b = ProviderContext("taxii", threat_actors=(ThreatActor("Fancy Bear", (), "taxii"),))
    clusters = correlate_indicators({ind_a: [ctx_a], ind_b: [ctx_b]})
    assert len(clusters) == 1
    assert set(clusters[0].indicators) == {ind_a, ind_b}
    assert "fancy bear" in clusters[0].edges[0].reason


def test_shared_campaign_correlates():
    ind_a, ind_b = ip("2.2.2.2"), ip("3.3.3.3")
    ctx_a = ProviderContext("misp", campaigns=(Campaign("Op Ghost", (), "misp"),))
    ctx_b = ProviderContext("opencti", campaigns=(Campaign("Op Ghost", (), "opencti"),))
    clusters = correlate_indicators({ind_a: [ctx_a], ind_b: [ctx_b]})
    assert len(clusters) == 1
    assert "Op Ghost" in clusters[0].shared_campaigns


def test_shared_attack_pattern_correlates():
    ind_a, ind_b = ip("4.4.4.4"), file_hash("a" * 64)
    ctx_a = ProviderContext("misp", attack_patterns=(AttackPatternRef("T1566.001", "", "", "misp"),))
    ctx_b = ProviderContext("opencti", attack_patterns=(AttackPatternRef("T1566.001", "", "", "opencti"),))
    clusters = correlate_indicators({ind_a: [ctx_a], ind_b: [ctx_b]})
    assert len(clusters) == 1
    assert "T1566.001" in clusters[0].shared_attack_patterns


def test_explicit_related_indicator_correlates():
    ind_a, ind_b = ip("5.5.5.5"), domain("related.example.com")
    ctx_a = ProviderContext("misp", related_indicators=(ind_b,))
    clusters = correlate_indicators({ind_a: [ctx_a], ind_b: []})
    assert len(clusters) == 1
    assert "misp reports these as related" in clusters[0].edges[0].reason


def test_unrelated_indicators_produce_no_cluster():
    ind_a, ind_b = ip("6.6.6.6"), ip("7.7.7.7")
    ctx_a = ProviderContext("misp", threat_actors=(ThreatActor("Lazarus", (), "misp"),))
    ctx_b = ProviderContext("misp", threat_actors=(ThreatActor("APT28", (), "misp"),))
    clusters = correlate_indicators({ind_a: [ctx_a], ind_b: [ctx_b]})
    assert clusters == []


def test_single_indicator_produces_no_clusters():
    assert correlate_indicators({ip(): []}) == []


def test_empty_input_produces_no_clusters():
    assert correlate_indicators({}) == []


def test_three_way_cluster_via_transitivity():
    # A shares an actor with B; B shares a campaign with C -- all three
    # end up in one connected component even though A and C share
    # nothing directly.
    ind_a, ind_b, ind_c = ip("8.8.8.8"), ip("9.9.9.9"), domain("c.example.com")
    ctx_a = ProviderContext("misp", threat_actors=(ThreatActor("APT28", (), "misp"),))
    ctx_b = ProviderContext(
        "taxii",
        threat_actors=(ThreatActor("APT28", (), "taxii"),),
        campaigns=(Campaign("Op Y", (), "taxii"),),
    )
    ctx_c = ProviderContext("opencti", campaigns=(Campaign("Op Y", (), "opencti"),))
    clusters = correlate_indicators({ind_a: [ctx_a], ind_b: [ctx_b], ind_c: [ctx_c]})
    assert len(clusters) == 1
    assert set(clusters[0].indicators) == {ind_a, ind_b, ind_c}


def test_no_context_at_all_never_correlates():
    ind_a, ind_b = ip("10.10.10.10"), ip("11.11.11.11")
    clusters = correlate_indicators({ind_a: [], ind_b: []})
    assert clusters == []
