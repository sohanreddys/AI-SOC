"""threat_intel — enrichment results from `services/threat-intel-engine`,
keyed by INDICATOR (ip/domain/url/hash), not host/user.

Design decision — a genuinely different event shape than the other 11
extractors, handled by the same pipeline: `threat-intel-engine`'s
`EnrichmentResult` (see that service's `threat_intel/models.py`) has no
`source`/`event_type`/`host_id` envelope -- it's `{"indicator":
{"type","value"}, "overall_malicious", "overall_score", "inconclusive",
...}`, the natural JSON shape of that dataclass. Rather than force a
collector-shaped envelope onto data that was never collector telemetry,
this extractor's `event_matcher` just checks for the keys
`EnrichmentResult` actually has. `pipeline.py`'s `process_event()` is
shape-agnostic by construction (every definition decides for itself
whether an event applies), so both event families can flow through one
`FeatureComputationEngine` instance without a special case.

Design decision — `entity_extractor` reproduces `Indicator.cache_key`'s
exact format (`f"{type}:{value}"`) rather than importing it: same
per-service isolation reasoning as everywhere else in this service, and
it's one line to keep in sync, not a hidden coupling.

Design decision — `inconclusive` results are excluded from every
feature here, not counted as "checked and clean": `EnrichmentResult`'s
own docstring (see that service's `models.py`) warns that
`overall_malicious=False` is byte-identical whether an indicator was
verified clean or never checked at all -- letting an inconclusive
result silently count toward `threatintel.enrichment_count` would carry
that same ambiguity into this store's numbers.
"""

from __future__ import annotations

from ..models import AggregationType, EntityType, FeatureDefinition, STANDARD_WINDOWS
from ..registry import register

# Reputation/malicious-verdict features don't need a 5m window -- a
# single indicator's threat-intel verdict doesn't burst the way live
# host telemetry does.
_REPUTATION_WINDOWS = [w for w in STANDARD_WINDOWS if w.name != "5m"]


def _is_enrichment_result(event: dict) -> bool:
    return (
        isinstance(event.get("indicator"), dict)
        and "overall_score" in event
        and "inconclusive" in event
        and not event.get("inconclusive")
    )


def _indicator_key(event: dict) -> str | None:
    indicator = event.get("indicator") or {}
    ind_type, value = indicator.get("type"), indicator.get("value")
    return f"{ind_type}:{value}" if ind_type and value else None


register(
    FeatureDefinition(
        name="threatintel.enrichment_count",
        version=1,
        entity_type=EntityType.INDICATOR,
        group="threat_intel",
        aggregation=AggregationType.COUNT,
        windows=_REPUTATION_WINDOWS,
        description="Conclusive enrichment lookups performed for this indicator, per window.",
        event_matcher=_is_enrichment_result,
        entity_extractor=_indicator_key,
    )
)

register(
    FeatureDefinition(
        name="threatintel.malicious_verdict_count",
        version=1,
        entity_type=EntityType.INDICATOR,
        group="threat_intel",
        aggregation=AggregationType.COUNT,
        windows=_REPUTATION_WINDOWS,
        description="Conclusive enrichment lookups that returned overall_malicious=True, per window.",
        event_matcher=lambda e: _is_enrichment_result(e) and e.get("overall_malicious") is True,
        entity_extractor=_indicator_key,
    )
)

register(
    FeatureDefinition(
        name="threatintel.reputation_score",
        version=1,
        entity_type=EntityType.INDICATOR,
        group="threat_intel",
        aggregation=AggregationType.LAST_VALUE,
        windows=_REPUTATION_WINDOWS,
        description="Most recent overall_score (0-100) seen for this indicator -- a point value, not summed/counted.",
        event_matcher=_is_enrichment_result,
        entity_extractor=_indicator_key,
        value_extractor=lambda e: e.get("overall_score"),
    )
)
