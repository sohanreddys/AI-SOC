"""TEMPORAL rule executor -- the one stateful type whose primary signal is
*when* or *how fast*, not event content on its own. Two distinct modes,
because "off-hours activity" and "rate spike vs. history" are genuinely
different questions:

- `time_window` — a per-event gate: does this (already content-matching)
  event's hour fall inside a configured off-hours range. Stateless in
  practice (no window needed), kept in this module rather than
  `stateless.py` because it's authored through the same TEMPORAL rule
  type and schema as `baseline_deviation`, not because it needs memory.
- `baseline_deviation` — real stateful rate comparison: bucket a long
  history window into `window_seconds`-sized buckets, compute mean/stdev
  across those buckets, and flag the *current* bucket's count as a
  z-score outlier -- the same z-score-against-a-trailing-baseline
  reasoning `explainable-ai/historical_comparison.py` already uses for a
  different purpose (there: explaining a single alert after the fact;
  here: detecting the spike as it happens), reimplemented locally per
  this project's per-service isolation convention.
"""

from __future__ import annotations

import statistics
from collections import defaultdict, deque
from datetime import datetime
from typing import Any

from ..condition_eval import evaluate_direct_condition
from ..models import Detection, Rule
from .base import WindowEntry, event_epoch, extract_group_key, group_key_to_entity, rule_group_by


def _event_hour(event: dict[str, Any]) -> int | None:
    ts = event.get("timestamp")
    if not ts:
        return None
    try:
        return datetime.fromisoformat(str(ts).replace("Z", "+00:00")).hour
    except ValueError:
        return None


class TemporalExecutor:
    def __init__(self, rule: Rule) -> None:
        self.rule = rule
        self.mode = rule.spec["mode"]
        self._group_by = rule_group_by(rule)
        self._condition = rule.spec["condition"]

        if self.mode == "time_window":
            self._start_hour = int(rule.spec["start_hour"])
            self._end_hour = int(rule.spec["end_hour"])
        else:
            self._window_seconds = float(rule.spec["window_seconds"])
            self._baseline_window_seconds = float(rule.spec["baseline_window_seconds"])
            self._z_threshold = float(rule.spec["z_score_threshold"])
            self._events: dict[tuple[str, ...], deque[WindowEntry]] = defaultdict(deque)
            self._last_fired: dict[tuple[str, ...], float] = {}

    def process_event(self, event: dict[str, Any]) -> Detection | None:
        if not evaluate_direct_condition(event, self._condition):
            return None
        key = extract_group_key(event, self._group_by)
        if key is None:
            return None

        if self.mode == "time_window":
            return self._check_time_window(key, event)
        return self._check_baseline_deviation(key, event)

    def _check_time_window(self, key: tuple[str, ...], event: dict[str, Any]) -> Detection | None:
        hour = _event_hour(event)
        if hour is None or not self._is_off_hours(hour):
            return None
        event_id = str(event.get("event_id", ""))
        return Detection(
            rule_id=self.rule.rule_id,
            rule_version=self.rule.version,
            rule_type=self.rule.rule_type,
            title=self.rule.title,
            level=self.rule.level,
            entity=group_key_to_entity(self._group_by, key),
            matched_event_ids=(event_id,) if event_id else (),
            evidence_summary=f"{self.rule.title}: off-hours activity at hour {hour} (off-hours window {self._start_hour}-{self._end_hour})",
            mitre_mapping=self.rule.mitre_mapping,
            timestamp=event_epoch(event),
            detail={"hour": hour, "start_hour": self._start_hour, "end_hour": self._end_hour},
        )

    def _is_off_hours(self, hour: int) -> bool:
        if self._start_hour <= self._end_hour:
            return self._start_hour <= hour < self._end_hour
        return hour >= self._start_hour or hour < self._end_hour  # wraps past midnight, e.g. 22 -> 6

    def _check_baseline_deviation(self, key: tuple[str, ...], event: dict[str, Any]) -> Detection | None:
        now = event_epoch(event)
        window = self._events[key]
        window.append(WindowEntry(at=now, event=event))
        while window and (now - window[0].at) > self._baseline_window_seconds:
            window.popleft()

        # Every entry is bucketed by its *age relative to `now`* -- bucket
        # 0 is always "the most recent `window_seconds`," bucket 1 the
        # `window_seconds` before that, and so on. This is what keeps the
        # current bucket and every historical bucket directly comparable:
        # both use the same width and the same phase (anchored to `now`,
        # not to a separate, independently-drifting start point) --
        # anchoring historical buckets to a fixed start timestamp instead
        # would let the two windows fall out of phase with each other on
        # perfectly regular traffic and produce a spurious deviation.
        max_buckets = max(1, int(self._baseline_window_seconds // self._window_seconds))
        bucket_counts = [0] * max_buckets
        for entry in window:
            idx = int((now - entry.at) // self._window_seconds)
            if idx < max_buckets:
                bucket_counts[idx] += 1

        current_count = bucket_counts[0]
        covered_buckets = int((now - window[0].at) // self._window_seconds)
        baseline_counts = bucket_counts[1 : max(1, covered_buckets) + 1]
        if len(baseline_counts) < 2:
            return None  # not enough history yet for a meaningful baseline

        mean = statistics.mean(baseline_counts)
        stdev = statistics.pstdev(baseline_counts)
        if stdev > 0:
            z_score = (current_count - mean) / stdev
        else:
            # A perfectly uniform baseline (real for strictly periodic
            # activity, e.g. a cron job every window) has zero variance --
            # dividing by it is undefined, but silently reporting "no
            # deviation" would be wrong in the opposite direction: *any*
            # departure from a deterministic baseline is maximally
            # significant, not insignificant. `inf` lets the threshold
            # check below behave correctly either way (a genuine spike is
            # always >= any finite threshold; an unchanged rate stays at
            # a 0.0 z-score, not `inf`).
            z_score = float("inf") if current_count > mean else 0.0
        if z_score < self._z_threshold:
            return None

        last_fired = self._last_fired.get(key)
        if last_fired is not None and (now - last_fired) < self._window_seconds:
            return None
        self._last_fired[key] = now

        current_cutoff = now - self._window_seconds
        event_ids = tuple(str(w.event.get("event_id", "")) for w in window if w.at >= current_cutoff and w.event.get("event_id"))
        return Detection(
            rule_id=self.rule.rule_id,
            rule_version=self.rule.version,
            rule_type=self.rule.rule_type,
            title=self.rule.title,
            level=self.rule.level,
            entity=group_key_to_entity(self._group_by, key),
            matched_event_ids=event_ids,
            evidence_summary=(
                f"{self.rule.title}: {current_count} events in the last {self._window_seconds:.0f}s vs. "
                f"baseline mean {mean:.2f} (z={z_score:.2f}, threshold {self._z_threshold:.2f})"
            ),
            mitre_mapping=self.rule.mitre_mapping,
            timestamp=now,
            detail={"current_count": current_count, "baseline_mean": mean, "baseline_stdev": stdev, "z_score": z_score},
        )
