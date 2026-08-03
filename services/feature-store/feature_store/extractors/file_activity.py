"""file_activity — file create/modify/delete volume per host, plus a
persistence-path write count that mirrors `threat-detection-engine/
detection/rules/persistence.py`'s own `_PERSISTENCE_PATH_MARKERS`
("LaunchAgents", "LaunchDaemons", "StartupItems") -- the same marker
set, reimplemented here (not imported, per-service isolation
convention) because this feature is exactly that rule's matching
condition turned into a windowed count instead of a per-event
detection: useful as a baseline a behavior detector could compare a new
single-event hit against ("has this host ever written here before")."""

from __future__ import annotations

from ..models import AggregationType, EntityType, FeatureDefinition, STANDARD_WINDOWS
from ..registry import register

_PERSISTENCE_PATH_MARKERS = ("LaunchAgents", "LaunchDaemons", "StartupItems")


def _is_write(event: dict) -> bool:
    return event.get("event_type") in {"file_created", "file_modified"}


def _is_persistence_path_write(event: dict) -> bool:
    if not _is_write(event):
        return False
    path = (event.get("data") or {}).get("path") or ""
    return any(marker in path for marker in _PERSISTENCE_PATH_MARKERS)


register(
    FeatureDefinition(
        name="file.write_count",
        version=1,
        entity_type=EntityType.HOST,
        group="file_activity",
        aggregation=AggregationType.COUNT,
        windows=STANDARD_WINDOWS,
        description="File creates/modifies on this host, per window.",
        event_matcher=_is_write,
        entity_extractor=lambda e: e.get("host_id"),
    )
)

register(
    FeatureDefinition(
        name="file.delete_count",
        version=1,
        entity_type=EntityType.HOST,
        group="file_activity",
        aggregation=AggregationType.COUNT,
        windows=STANDARD_WINDOWS,
        description="File deletes on this host, per window.",
        event_matcher=lambda e: e.get("event_type") == "file_deleted",
        entity_extractor=lambda e: e.get("host_id"),
    )
)

register(
    FeatureDefinition(
        name="file.persistence_path_write_count",
        version=1,
        entity_type=EntityType.HOST,
        group="file_activity",
        aggregation=AggregationType.COUNT,
        windows=STANDARD_WINDOWS,
        description="Writes under LaunchAgents/LaunchDaemons/StartupItems on this host, per window.",
        event_matcher=_is_persistence_path_write,
        entity_extractor=lambda e: e.get("host_id"),
    )
)

register(
    FeatureDefinition(
        name="file.distinct_paths_modified",
        version=1,
        entity_type=EntityType.HOST,
        group="file_activity",
        aggregation=AggregationType.DISTINCT_COUNT,
        windows=STANDARD_WINDOWS,
        description="Distinct file paths touched on this host, per window.",
        event_matcher=lambda e: _is_write(e) and (e.get("data") or {}).get("path"),
        entity_extractor=lambda e: e.get("host_id"),
        value_extractor=lambda e: (e.get("data") or {}).get("path"),
    )
)
