# IOC correlation: given a batch of indicators enriched together (e.g.
# every indicator extracted from one detection, or a set an analyst is
# investigating together) and each one's `ProviderContext`s, find which
# indicators are actually *related* — sharing a threat actor, a campaign,
# an ATT&CK technique, or directly co-occurring in the same source
# report/event — and group them into clusters.
#
# Design decision — correlation only runs across the batch handed to it,
# not against this engine's entire enrichment history: a proper
# indicator-relationship graph spanning every indicator this engine has
# ever seen would need a real graph database (this project's own
# `storage-layer` already has a Chroma vector-DB backend for a different
# kind of similarity search, but no graph store) — a real, documented
# follow-up, not silently pretended to already exist here. What's real
# today: correlating indicators within one enrichment batch, which is
# exactly the shape `ContextualEnrichmentEngine.enrich_many_with_context()`
# already produces.
#
# Design decision — union-find over three real relationship signals
# (shared threat actor, shared campaign, shared ATT&CK technique) plus a
# fourth structural one (a provider explicitly reporting the two
# indicators as related, e.g. via a MISP event's other attributes or a
# STIX bundle's `relationship` SROs) — not a fuzzy/statistical similarity
# score. Each edge names its own reason, so a cluster's evidence is
# always inspectable, not an opaque grouping.

from __future__ import annotations

from dataclasses import dataclass
from typing import Mapping

from .context import ProviderContext
from .models import Indicator


@dataclass(frozen=True, slots=True)
class CorrelationEdge:
    indicator_a: Indicator
    indicator_b: Indicator
    reason: str


@dataclass(frozen=True, slots=True)
class CorrelationCluster:
    indicators: tuple[Indicator, ...]
    edges: tuple[CorrelationEdge, ...]
    shared_threat_actors: tuple[str, ...]
    shared_campaigns: tuple[str, ...]
    shared_attack_patterns: tuple[str, ...]


class _UnionFind:
    def __init__(self, items: list[Indicator]) -> None:
        self._parent = {item: item for item in items}

    def find(self, item: Indicator) -> Indicator:
        root = item
        while self._parent[root] != root:
            root = self._parent[root]
        while self._parent[item] != root:
            self._parent[item], item = root, self._parent[item]
        return root

    def union(self, a: Indicator, b: Indicator) -> None:
        root_a, root_b = self.find(a), self.find(b)
        if root_a != root_b:
            self._parent[root_b] = root_a


def _actor_keys(ctx: ProviderContext) -> set[str]:
    keys = set()
    for actor in ctx.threat_actors:
        keys.add(actor.name.lower())
        keys.update(a.lower() for a in actor.aliases)
    return keys


def _campaign_keys(ctx: ProviderContext) -> set[str]:
    keys = set()
    for campaign in ctx.campaigns:
        keys.add(campaign.name.lower())
        keys.update(a.lower() for a in campaign.aliases)
    return keys


def _technique_keys(ctx: ProviderContext) -> set[str]:
    return {ap.technique_id for ap in ctx.attack_patterns}


def correlate_indicators(
    contexts_by_indicator: Mapping[Indicator, list[ProviderContext]],
) -> list[CorrelationCluster]:
    indicators = list(contexts_by_indicator.keys())
    if len(indicators) < 2:
        return []

    uf = _UnionFind(indicators)
    edges: list[CorrelationEdge] = []

    for i, ind_a in enumerate(indicators):
        for ind_b in indicators[i + 1 :]:
            contexts_a = contexts_by_indicator[ind_a]
            contexts_b = contexts_by_indicator[ind_b]
            reasons = _relate(ind_a, contexts_a, ind_b, contexts_b)
            for reason in reasons:
                edges.append(CorrelationEdge(ind_a, ind_b, reason))
                uf.union(ind_a, ind_b)

    groups: dict[Indicator, list[Indicator]] = {}
    for ind in indicators:
        groups.setdefault(uf.find(ind), []).append(ind)

    clusters = []
    for members in groups.values():
        if len(members) < 2:
            continue
        member_set = set(members)
        cluster_edges = tuple(e for e in edges if e.indicator_a in member_set and e.indicator_b in member_set)
        actors: set[str] = set()
        campaigns: set[str] = set()
        techniques: set[str] = set()
        for member in members:
            for ctx in contexts_by_indicator[member]:
                actors.update(a.name for a in ctx.threat_actors)
                campaigns.update(c.name for c in ctx.campaigns)
                techniques.update(ap.technique_id for ap in ctx.attack_patterns)
        clusters.append(
            CorrelationCluster(
                indicators=tuple(members),
                edges=cluster_edges,
                shared_threat_actors=tuple(sorted(actors)),
                shared_campaigns=tuple(sorted(campaigns)),
                shared_attack_patterns=tuple(sorted(techniques)),
            )
        )
    return clusters


def _relate(
    ind_a: Indicator, contexts_a: list[ProviderContext], ind_b: Indicator, contexts_b: list[ProviderContext]
) -> list[str]:
    reasons: list[str] = []

    actors_a = set().union(*(_actor_keys(c) for c in contexts_a)) if contexts_a else set()
    actors_b = set().union(*(_actor_keys(c) for c in contexts_b)) if contexts_b else set()
    for shared in actors_a & actors_b:
        reasons.append(f"shared threat actor: {shared}")

    campaigns_a = set().union(*(_campaign_keys(c) for c in contexts_a)) if contexts_a else set()
    campaigns_b = set().union(*(_campaign_keys(c) for c in contexts_b)) if contexts_b else set()
    for shared in campaigns_a & campaigns_b:
        reasons.append(f"shared campaign: {shared}")

    techniques_a = set().union(*(_technique_keys(c) for c in contexts_a)) if contexts_a else set()
    techniques_b = set().union(*(_technique_keys(c) for c in contexts_b)) if contexts_b else set()
    for shared in techniques_a & techniques_b:
        reasons.append(f"shared ATT&CK technique: {shared}")

    for ctx in contexts_a:
        if ind_b in ctx.related_indicators:
            reasons.append(f"{ctx.provider} reports these as related")
    for ctx in contexts_b:
        if ind_a in ctx.related_indicators:
            reasons.append(f"{ctx.provider} reports these as related")

    return reasons
