"""Turns a stream of `Contribution`s (from `features.py`) into one
`FeatureVector` per entity per tumbling window — the same "accumulate,
then emit on window close" shape `ai-engine/ai_engine/features.py`'s
`HostWindowAggregator` already established for hosts, generalized here
to run one aggregator per entity type.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field

from .features import FEATURE_SCHEMAS, RATIO_SPECS, Contribution
from .models import EntityType, FeatureVector


@dataclass(slots=True)
class _EntityWindow:
    window_start: float
    counters: dict[str, float] = field(default_factory=dict)
    sets: dict[str, set] = field(default_factory=lambda: defaultdict(set))
    last_event_id: str = ""


class WindowAggregator:
    def __init__(self, entity_type: EntityType, window_seconds: float = 300.0) -> None:
        self.entity_type = entity_type
        self.window_seconds = window_seconds
        self._windows: dict[str, _EntityWindow] = {}
        self._ratio_specs = RATIO_SPECS.get(entity_type, {})

    def observe(self, contribution: Contribution, now: float, event_id: str) -> FeatureVector | None:
        closed: FeatureVector | None = None
        window = self._windows.get(contribution.entity_id)
        if window is not None and (now - window.window_start) >= self.window_seconds:
            closed = self._finalize(contribution.entity_id, window)
            window = None
        if window is None:
            window = _EntityWindow(window_start=now)
            self._windows[contribution.entity_id] = window

        for name, delta in contribution.counters.items():
            window.counters[name] = window.counters.get(name, 0.0) + delta
        for name, value in contribution.set_additions.items():
            window.sets[name].add(value)
        window.last_event_id = event_id

        return closed

    def flush_all(self) -> list[FeatureVector]:
        """Force-closes every open window -- used at shutdown and in
        tests, so a window that never naturally rolls over (a quiet
        entity) still gets one final observation recorded rather than
        silently discarding partial data."""
        out = []
        for entity_id, window in list(self._windows.items()):
            out.append(self._finalize(entity_id, window))
        self._windows.clear()
        return out

    def _finalize(self, entity_id: str, window: _EntityWindow) -> FeatureVector:
        features: dict[str, float] = dict(window.counters)
        for name, members in window.sets.items():
            features[name] = float(len(members))
        for ratio_name, (numerator, denominator) in self._ratio_specs.items():
            denom_value = features.get(denominator, 0.0)
            features[ratio_name] = (features.get(numerator, 0.0) / denom_value) if denom_value > 0 else 0.0
        # Every schema-declared feature is present, even at 0 -- a
        # baseline/z-score consumer should never have to guess whether a
        # missing key means "zero" or "not computed yet."
        for name in FEATURE_SCHEMAS[self.entity_type]:
            features.setdefault(name, 0.0)
        return FeatureVector(
            entity_type=self.entity_type, entity_id=entity_id, features=features,
            event_id=window.last_event_id, as_of=window.window_start,
        )
