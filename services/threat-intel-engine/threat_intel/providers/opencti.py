# OpenCTI (https://www.opencti.io/) GraphQL API — queries
# `stixCyberObservables` for an indicator's value and walks its
# `stixCoreRelationships` to reach related `IntrusionSet` (OpenCTI's
# entity for threat-actor-like activity clusters), `Campaign`, and
# `AttackPattern` entities in one round trip.
#
# Design decision — a real, documented query shape, explicitly scoped and
# version-honest: OpenCTI's GraphQL schema (filter syntax especially) has
# changed across major versions and individual deployments customize
# their schema further. This provider targets the shape OpenCTI's own
# published API documentation describes for a stock instance -- a
# genuinely working integration against that shape, not a claim that it
# covers every OpenCTI version or customization. `__typename` is
# requested explicitly so a related entity's real GraphQL union type
# (ThreatActor vs. IntrusionSet vs. Campaign vs. AttackPattern) drives
# dispatch in Python, rather than guessing from field presence.

from __future__ import annotations

from typing import Any

import httpx

from ..actor_mapping import from_opencti_campaign, from_opencti_intrusion_set
from ..attack_mapping import from_opencti_attack_pattern
from ..config import ProviderConfig
from ..context import ProviderContext
from ..models import Indicator, IndicatorType, ProviderVerdict
from ..rate_limiter import RateLimiter
from .base import ThreatIntelProvider

_DEFAULT_BASE_URL = "https://opencti.example.org"

_QUERY = """
query ObservableLookup($search: String!) {
  stixCyberObservables(filters: {mode: and, filters: [{key: "value", values: [$search]}], filterGroups: []}, first: 5) {
    edges {
      node {
        id
        observable_value
        x_opencti_score
        stixCoreRelationships {
          edges {
            node {
              relationship_type
              to {
                __typename
                ... on IntrusionSet { id name aliases confidence description }
                ... on Campaign { id name aliases confidence description first_seen last_seen }
                ... on AttackPattern { id name x_mitre_id killChainPhases { edges { node { phase_name } } } }
              }
            }
          }
        }
      }
    }
  }
}
"""


class OpenCTIProvider(ThreatIntelProvider):
    name = "opencti"
    supported_types = frozenset({IndicatorType.IP, IndicatorType.DOMAIN, IndicatorType.URL, IndicatorType.HASH})

    def __init__(self, config: ProviderConfig, client: httpx.AsyncClient | None = None) -> None:
        self._config = config
        self._client = client
        self._base_url = config.base_url or _DEFAULT_BASE_URL
        self._rate_limiter = RateLimiter(config.rate_limit.max_calls, config.rate_limit.period_seconds)

    @property
    def configured(self) -> bool:
        return bool(self._config.api_key)

    async def _query(self, indicator: Indicator) -> list[dict[str, Any]] | None:
        await self._rate_limiter.acquire()
        client = self._client or httpx.AsyncClient(timeout=15.0)
        owns_client = self._client is None
        try:
            response = await client.post(
                f"{self._base_url}/graphql",
                json={"query": _QUERY, "variables": {"search": indicator.value}},
                headers={"Authorization": f"Bearer {self._config.api_key}", "Content-Type": "application/json"},
            )
            response.raise_for_status()
            payload = response.json()
            if payload.get("errors"):
                return None
            edges = payload.get("data", {}).get("stixCyberObservables", {}).get("edges", []) or []
            return [e["node"] for e in edges if isinstance(e, dict) and "node" in e]
        finally:
            if owns_client:
                await client.aclose()

    async def lookup(self, indicator: Indicator) -> ProviderVerdict:
        if not self.configured:
            return ProviderVerdict(self.name, indicator, None, None, "OpenCTI API token not configured", {}, error="not configured")
        if indicator.type not in self.supported_types:
            return ProviderVerdict(self.name, indicator, None, None, "unsupported indicator type", {}, error="unsupported indicator type")

        try:
            nodes = await self._query(indicator)
        except httpx.HTTPError as exc:
            return ProviderVerdict(self.name, indicator, None, None, "request failed", {}, error=str(exc))
        if nodes is None:
            return ProviderVerdict(self.name, indicator, None, None, "GraphQL query returned errors", {}, error="graphql error")
        if not nodes:
            return ProviderVerdict(self.name, indicator, False, 0.0, "no OpenCTI observable found", {})

        scores = [n.get("x_opencti_score") for n in nodes if isinstance(n.get("x_opencti_score"), (int, float))]
        score = float(max(scores)) if scores else 50.0
        detail = f"{len(nodes)} OpenCTI observable(s) found" + (f", score={score:.0f}" if scores else " (no native score reported)")
        return ProviderVerdict(self.name, indicator, True, score, detail, {"observables": nodes})

    async def get_context(self, indicator: Indicator) -> ProviderContext | None:
        if not self.configured or indicator.type not in self.supported_types:
            return None
        try:
            nodes = await self._query(indicator)
        except httpx.HTTPError:
            return None
        if not nodes:
            return None

        actors, campaigns, attack_patterns = [], [], []
        native_confidences = []
        for node in nodes:
            relationships = node.get("stixCoreRelationships", {}).get("edges", []) or []
            for edge in relationships:
                related = (edge.get("node") or {}).get("to") or {}
                typename = related.get("__typename")
                if typename == "IntrusionSet":
                    actor = from_opencti_intrusion_set(related, source=self.name)
                    if actor is not None:
                        actors.append(actor)
                        if actor.confidence is not None:
                            native_confidences.append(actor.confidence)
                elif typename == "Campaign":
                    campaign = from_opencti_campaign(related, source=self.name)
                    if campaign is not None:
                        campaigns.append(campaign)
                elif typename == "AttackPattern":
                    pattern = from_opencti_attack_pattern(related, source=self.name)
                    if pattern is not None:
                        attack_patterns.append(pattern)

        native_confidence = sum(native_confidences) / len(native_confidences) if native_confidences else None
        return ProviderContext(
            provider=self.name,
            threat_actors=tuple(actors),
            campaigns=tuple(campaigns),
            attack_patterns=tuple(attack_patterns),
            native_confidence=native_confidence,
            raw={"observables": nodes},
        )
