"""CORRELATION rule executor -- "did distinct patterns A and B (and C...)
each occur at least once, unordered, within window W" for the same
entity. A join across event patterns, not a count of one pattern
(THRESHOLD) and not an ordered chain (SEQUENCE) -- e.g. "a file download
AND a process execution from a temp directory, from the same host, within
five minutes" doesn't care which happened first, only that both did.
"""

from __future__ import annotations

from collections import defaultdict, deque
from typing import Any

from ..condition_eval import evaluate_direct_condition
from ..models import Detection, Rule
from .base import WindowEntry, event_epoch, extract_group_key, group_key_to_entity, rule_group_by, rule_window_seconds


class CorrelationExecutor:
    def __init__(self, rule: Rule) -> None:
        self.rule = rule
        self._group_by = rule_group_by(rule)
        self._window_seconds = rule_window_seconds(rule)
        self._patterns: tuple[tuple[str, Any], ...] = rule.spec["patterns"]
        require = rule.spec["require"]
        self._required_count = len(self._patterns) if require == "all" else int(require)
        # Per group-by key, per pattern name, a pruned sliding window of
        # the events that matched that specific pattern.
        self._windows: dict[tuple[str, ...], dict[str, deque[WindowEntry]]] = defaultdict(lambda: defaultdict(deque))
        self._last_fired: dict[tuple[str, ...], float] = {}

    def process_event(self, event: dict[str, Any]) -> Detection | None:
        key = extract_group_key(event, self._group_by)
        if key is None:
            return None

        now = event_epoch(event)
        matched_patterns = [name for name, condition in self._patterns if evaluate_direct_condition(event, condition)]
        if not matched_patterns:
            return None

        pattern_windows = self._windows[key]
        for name in matched_patterns:
            pattern_windows[name].append(WindowEntry(at=now, event=event))
        for window in pattern_windows.values():
            self._prune(window, now)

        satisfied = [name for name, _ in self._patterns if pattern_windows.get(name)]
        if len(satisfied) < self._required_count:
            return None

        last_fired = self._last_fired.get(key)
        if last_fired is not None and (now - last_fired) < self._window_seconds:
            return None
        self._last_fired[key] = now

        seen_ids: set[str] = set()
        event_ids: list[str] = []
        for name in satisfied:
            for entry in pattern_windows[name]:
                eid = str(entry.event.get("event_id", ""))
                if eid and eid not in seen_ids:
                    seen_ids.add(eid)
                    event_ids.append(eid)

        return Detection(
            rule_id=self.rule.rule_id,
            rule_version=self.rule.version,
            rule_type=self.rule.rule_type,
            title=self.rule.title,
            level=self.rule.level,
            entity=group_key_to_entity(self._group_by, key),
            matched_event_ids=tuple(event_ids),
            evidence_summary=f"{self.rule.title}: patterns {satisfied} all present within {self._window_seconds:.0f}s",
            mitre_mapping=self.rule.mitre_mapping,
            timestamp=now,
            detail={"satisfied_patterns": satisfied, "required": self._required_count},
        )

    def _prune(self, window: deque[WindowEntry], now: float) -> None:
        while window and (now - window[0].at) > self._window_seconds:
            window.popleft()
