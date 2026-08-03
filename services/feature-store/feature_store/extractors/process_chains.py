"""process_chains — parent-child process relationships, real
`endpoint-telemetry-framework`-precedented signal: `PersistenceDetector`
already links a persistence-artifact write to a later matching process
exec (see that service's `correlation/persistence_detector.py`); this
group is the complementary *volume/diversity* view over the same
`ppid`/`exe` fields -- not a duplicate of PersistenceDetector's
specific-chain-matching job, a different question ("how much and how
varied is this host's parent-child activity") a detector can baseline
against."""

from __future__ import annotations

from ..models import AggregationType, EntityType, FeatureDefinition, STANDARD_WINDOWS
from ..registry import register


def _has_ppid(event: dict) -> bool:
    return event.get("event_type") == "process_start" and (event.get("data") or {}).get("ppid") is not None


def _parent_child_pair(event: dict) -> str:
    data = event.get("data") or {}
    return f"{data.get('ppid')}->{data.get('exe') or data.get('name')}"


register(
    FeatureDefinition(
        name="process.chain_count",
        version=1,
        entity_type=EntityType.HOST,
        group="process_chains",
        aggregation=AggregationType.COUNT,
        windows=STANDARD_WINDOWS,
        description="Process starts with a known parent PID on this host, per window.",
        event_matcher=_has_ppid,
        entity_extractor=lambda e: e.get("host_id"),
    )
)

register(
    FeatureDefinition(
        name="process.distinct_parent_child_pairs",
        version=1,
        entity_type=EntityType.HOST,
        group="process_chains",
        aggregation=AggregationType.DISTINCT_COUNT,
        windows=STANDARD_WINDOWS,
        description="Distinct (ppid -> exe) pairs on this host, per window -- a spike relative to process.exec_count "
        "means the same small set of parents is spawning many different children, or vice versa.",
        event_matcher=_has_ppid,
        entity_extractor=lambda e: e.get("host_id"),
        value_extractor=_parent_child_pair,
    )
)

register(
    FeatureDefinition(
        name="process.reparented_exec_count",
        version=1,
        entity_type=EntityType.HOST,
        group="process_chains",
        aggregation=AggregationType.COUNT,
        windows=STANDARD_WINDOWS,
        description="Process starts whose parent PID is 1 (reparented to launchd/init, not a live parent) -- "
        "orphaned/daemonized processes are a real, if noisy, persistence-adjacent signal.",
        event_matcher=lambda e: _has_ppid(e) and (e.get("data") or {}).get("ppid") == 1,
        entity_extractor=lambda e: e.get("host_id"),
    )
)
