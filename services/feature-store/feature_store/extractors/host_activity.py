"""host_activity — overall telemetry volume per host, the baseline every
other host-scoped feature group's counts should be read relative to
(e.g. a host's `process.exec_count` only means much next to its
`host.event_count` for the same window)."""

from __future__ import annotations

from ..models import AggregationType, EntityType, FeatureDefinition, STANDARD_WINDOWS
from ..registry import register

register(
    FeatureDefinition(
        name="host.event_count",
        version=1,
        entity_type=EntityType.HOST,
        group="host_activity",
        aggregation=AggregationType.COUNT,
        windows=STANDARD_WINDOWS,
        description="Every telemetry event seen from this host, per window.",
        event_matcher=lambda e: e.get("host_id") is not None,
        entity_extractor=lambda e: e.get("host_id"),
    )
)

register(
    FeatureDefinition(
        name="host.event_rate",
        version=1,
        entity_type=EntityType.HOST,
        group="host_activity",
        aggregation=AggregationType.RATE,
        windows=STANDARD_WINDOWS,
        description="Events per second from this host, per window.",
        event_matcher=lambda e: e.get("host_id") is not None,
        entity_extractor=lambda e: e.get("host_id"),
    )
)

register(
    FeatureDefinition(
        name="host.distinct_event_types",
        version=1,
        entity_type=EntityType.HOST,
        group="host_activity",
        aggregation=AggregationType.DISTINCT_COUNT,
        windows=STANDARD_WINDOWS,
        description="Distinct event_type values seen from this host, per window -- a crude activity-diversity signal.",
        event_matcher=lambda e: e.get("host_id") is not None and e.get("event_type") is not None,
        entity_extractor=lambda e: e.get("host_id"),
        value_extractor=lambda e: e.get("event_type"),
    )
)
