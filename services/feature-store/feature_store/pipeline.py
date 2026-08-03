"""FeatureComputationEngine — "automatic feature computation," made
concrete: feed it one event, every registered `FeatureDefinition` whose
`event_matcher` applies gets its sliding window updated and the online
store refreshed, with no per-feature wiring the caller has to remember
to do. Adding a 13th feature group means writing one extractor module
(which self-registers on import, see `extractors/__init__.py`) --
`pipeline.py` never changes.

Design decision — online writes happen on every matching event, offline
writes happen on a periodic materialization tick, not both on every
event: the online store's whole purpose is "the freshest possible
answer," so it's updated immediately. The offline store's purpose is
historical snapshots for point-in-time queries -- writing a new row on
every single contributing event (a host emitting hundreds of events/sec)
would make the offline table's write volume scale with raw event
volume, not with how often anyone actually needs a *distinguishable*
historical point. A periodic tick (default 60s, configurable) is the
standard time-series downsampling tradeoff: coarser history in exchange
for bounded write volume, the same tradeoff every metrics/monitoring
system (Prometheus's own scrape interval) makes for the same reason.

Design decision — `_active_keys` bounds what `materialize_snapshot()`
has to scan: without tracking which (definition, entity_id) pairs have
actually seen an event, a snapshot tick would need to iterate every
entity_id that has *ever* existed, forever -- the same unbounded-
cardinality risk this project has repeatedly caught and bounded
elsewhere (see `windows.py`'s own docstring for the list of precedents).
Bounded here by simply being a real hash set of pairs the pipeline has
actually observed, cleared of nothing (a live SOC's entity_id
cardinality -- hosts and users -- is small and stable, unlike a
per-event fingerprint cache), which is the correct tradeoff for this
specific access pattern.
"""

from __future__ import annotations

import json
import logging
import os
import time
from pathlib import Path
from typing import Callable

from .models import EntityType, FeatureValue
from .offline_store import OfflineFeatureStore
from .online_store import OnlineFeatureStore
from .registry import list_definitions
from .windows import SlidingWindowStore

logger = logging.getLogger("feature_store.pipeline")


class FeatureComputationEngine:
    def __init__(
        self,
        window_store: SlidingWindowStore | None = None,
        online_store: OnlineFeatureStore | None = None,
        offline_store: OfflineFeatureStore | None = None,
        online_ttl_multiplier: float = 2.0,
    ) -> None:
        self.window_store = window_store or SlidingWindowStore()
        self.online_store = online_store
        self.offline_store = offline_store
        self._online_ttl_multiplier = online_ttl_multiplier
        self._active_keys: set[tuple[str, int, EntityType, str]] = set()
        self.events_processed = 0
        self.feature_updates = 0

    def process_event(self, event: dict, event_timestamp: float | None = None) -> int:
        """Returns how many (definition, window) pairs this one event
        updated -- 0 for an event nothing in the registry matches,
        which is the normal case for most events (a feature store only
        cares about a subset of all telemetry)."""
        event_timestamp = event_timestamp if event_timestamp is not None else time.time()
        updates = 0

        for definition in list_definitions():
            try:
                if not definition.event_matcher(event):
                    continue
                entity_id = definition.entity_extractor(event)
                if not entity_id:
                    continue
                value = definition.value_extractor(event) if definition.value_extractor else 1
            except Exception:
                logger.exception("extractor for %s raised on event_type=%s", definition.name, event.get("event_type"))
                continue

            self._active_keys.add((definition.name, definition.version, definition.entity_type, entity_id))

            for window in definition.windows:
                self.window_store.record(
                    definition.entity_type.value, entity_id, definition.name, definition.version,
                    window, event_timestamp, value,
                )
                updates += 1

                if self.online_store is not None:
                    agg_value, event_count = self.window_store.read(
                        definition.entity_type.value, entity_id, definition.name, definition.version,
                        window, definition.aggregation, as_of=event_timestamp,
                    )
                    fv = FeatureValue(
                        entity_type=definition.entity_type, entity_id=entity_id,
                        feature_name=definition.name, feature_version=definition.version,
                        window_name=window.name, value=agg_value, event_count=event_count,
                        as_of=event_timestamp, computed_at=time.time(),
                    )
                    self.online_store.write(fv, ttl_seconds=int(window.seconds * self._online_ttl_multiplier))

        self.events_processed += 1
        self.feature_updates += updates
        return updates

    def materialize_snapshot(self, as_of: float | None = None) -> int:
        """Writes one offline-store row per currently-active (definition,
        entity_id, window) combination -- the periodic tick described in
        this module's docstring. Returns how many rows were written."""
        if self.offline_store is None:
            return 0
        as_of = as_of if as_of is not None else time.time()

        from .registry import get_definition

        rows: list[FeatureValue] = []
        for name, version, entity_type, entity_id in self._active_keys:
            definition = get_definition(name, version)
            for window in definition.windows:
                agg_value, event_count = self.window_store.read(
                    entity_type.value, entity_id, name, version, window, definition.aggregation, as_of=as_of,
                )
                rows.append(
                    FeatureValue(
                        entity_type=entity_type, entity_id=entity_id, feature_name=name, feature_version=version,
                        window_name=window.name, value=agg_value, event_count=event_count,
                        as_of=as_of, computed_at=time.time(),
                    )
                )
        self.offline_store.write_many(rows)
        return len(rows)

    def run_from_file(
        self,
        path: str | Path,
        should_stop: Callable[[], bool],
        poll_interval: float = 0.5,
        materialize_interval: float = 60.0,
    ) -> None:
        """Standalone ingestion mode: tails a JSONL event file (the same
        `raw/*.jsonl`/`normalized/*.jsonl` shape every other file-watch
        stage in this project already tails) and calls `process_event()`
        per line, with `materialize_snapshot()` on a timer. Reimplements
        `FileTailer` rather than cross-importing, same per-service
        isolation convention as `kafka-streaming-layer/streaming_sdk/
        adapters/collector_bridge.py`'s own copy.
        """
        from ._file_tail import FileTailer

        tailer = FileTailer(path, from_start=False, poll_interval=poll_interval)
        last_materialize = time.time()

        for raw_line in tailer.lines(should_stop):
            try:
                event = json.loads(raw_line)
            except json.JSONDecodeError:
                logger.debug("skipping non-JSON line: %s", raw_line[:120])
                continue
            self.process_event(event)

            now = time.time()
            if now - last_materialize >= materialize_interval:
                written = self.materialize_snapshot(as_of=now)
                logger.info("materialized %d offline snapshot rows", written)
                last_materialize = now

        # Final snapshot on clean shutdown so the last few seconds of
        # activity aren't lost to the next materialize tick that never
        # comes.
        self.materialize_snapshot()
