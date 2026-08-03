"""process_frequency — how often processes run on a host, and how
varied the set of process names is (a host that suddenly starts
exec'ing dozens of never-seen-before binaries is a stronger signal than
raw exec count alone)."""

from __future__ import annotations

from ..models import AggregationType, EntityType, FeatureDefinition, STANDARD_WINDOWS
from ..registry import register


def _is_process_start(event: dict) -> bool:
    return event.get("event_type") == "process_start"


register(
    FeatureDefinition(
        name="process.exec_count",
        version=1,
        entity_type=EntityType.HOST,
        group="process_frequency",
        aggregation=AggregationType.COUNT,
        windows=STANDARD_WINDOWS,
        description="Process starts on this host, per window.",
        event_matcher=_is_process_start,
        entity_extractor=lambda e: e.get("host_id"),
    )
)

register(
    FeatureDefinition(
        name="process.stop_count",
        version=1,
        entity_type=EntityType.HOST,
        group="process_frequency",
        aggregation=AggregationType.COUNT,
        windows=STANDARD_WINDOWS,
        description="Process exits on this host, per window.",
        event_matcher=lambda e: e.get("event_type") == "process_stop",
        entity_extractor=lambda e: e.get("host_id"),
    )
)

register(
    FeatureDefinition(
        name="process.distinct_names",
        version=1,
        entity_type=EntityType.HOST,
        group="process_frequency",
        aggregation=AggregationType.DISTINCT_COUNT,
        windows=STANDARD_WINDOWS,
        description="Distinct process names executed on this host, per window.",
        event_matcher=_is_process_start,
        entity_extractor=lambda e: e.get("host_id"),
        value_extractor=lambda e: (e.get("data") or {}).get("name"),
    )
)
