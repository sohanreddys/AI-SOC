"""THRESHOLD rule executor -- "N or more matching events for the same
group-by key within window W," the pure-count stateful rule type (e.g.
five failed logins in ninety seconds is credential stuffing; one is
nothing). See `models.py`'s module docstring for how this differs from
CORRELATION (distinct patterns, not one repeated count) and BEHAVIORAL
(a boolean expression over several metrics, not one count against one
bound).
"""

from __future__ import annotations

from collections import defaultdict, deque
from typing import Any

from ..condition_eval import evaluate_direct_condition
from ..models import Detection, Rule
from .base import WindowEntry, event_epoch, extract_group_key, group_key_to_entity, rule_group_by, rule_window_seconds


class ThresholdExecutor:
    def __init__(self, rule: Rule) -> None:
        self.rule = rule
        self._group_by = rule_group_by(rule)
        self._window_seconds = rule_window_seconds(rule)
        self._count = int(rule.spec["count"])
        self._condition = rule.spec["condition"]
        self._windows: dict[tuple[str, ...], deque[WindowEntry]] = defaultdict(deque)
        # Suppresses re-firing on every subsequent event once the
        # threshold is already crossed within the same window -- the
        # same cooldown reasoning `behavior_engine.py`'s own docstring
        # gives: the finding already exists, re-emitting it for event 6,
        # 7, 8... of the same burst adds noise, not new information.
        self._last_fired: dict[tuple[str, ...], float] = {}

    def process_event(self, event: dict[str, Any]) -> Detection | None:
        if not evaluate_direct_condition(event, self._condition):
            return None
        key = extract_group_key(event, self._group_by)
        if key is None:
            return None

        now = event_epoch(event)
        window = self._windows[key]
        window.append(WindowEntry(at=now, event=event))
        self._prune(window, now)

        if len(window) < self._count:
            return None

        last_fired = self._last_fired.get(key)
        if last_fired is not None and (now - last_fired) < self._window_seconds:
            return None

        self._last_fired[key] = now
        event_ids = tuple(str(w.event.get("event_id", "")) for w in window if w.event.get("event_id"))
        return Detection(
            rule_id=self.rule.rule_id,
            rule_version=self.rule.version,
            rule_type=self.rule.rule_type,
            title=self.rule.title,
            level=self.rule.level,
            entity=group_key_to_entity(self._group_by, key),
            matched_event_ids=event_ids,
            evidence_summary=f"{self.rule.title}: {len(window)} matching events within {self._window_seconds:.0f}s (threshold {self._count})",
            mitre_mapping=self.rule.mitre_mapping,
            timestamp=now,
            detail={"count": len(window), "threshold": self._count, "window_seconds": self._window_seconds},
        )

    def _prune(self, window: deque[WindowEntry], now: float) -> None:
        while window and (now - window[0].at) > self._window_seconds:
            window.popleft()
