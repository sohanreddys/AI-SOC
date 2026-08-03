"""SEQUENCE rule executor -- "did patterns A, B, C occur *in that order*
within window W" for the same entity. The one stateful type where order
is the signal: a download-then-execute-then-persist chain is a real
attack story; execute-then-download-then-persist from the same three
events is not the same thing, unlike CORRELATION (which would treat both
as equally satisfying).

Design decision — multiple concurrent in-progress attempts per key, not
one: a host can plausibly start two independent candidate sequences close
together (two different downloads, say), and collapsing to a single
"current step" per key would let a later false start silently reset
genuine progress on an earlier one. Each attempt tracks its own
`next_index`/`started_at`/matched events; completing any one attempt
fires a detection and clears the rest for that key (the same cooldown
reasoning every other stateful executor here uses — one finding per real
occurrence, not one per attempt that happened to be in flight).
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any

from ..condition_eval import evaluate_direct_condition
from ..models import Detection, Rule
from .base import event_epoch, extract_group_key, group_key_to_entity, rule_group_by, rule_window_seconds

_MAX_CONCURRENT_ATTEMPTS = 50


@dataclass
class _Attempt:
    started_at: float
    next_index: int
    matched_event_ids: list[str] = field(default_factory=list)
    last_matched_at: float = 0.0


class SequenceExecutor:
    def __init__(self, rule: Rule) -> None:
        self.rule = rule
        self._group_by = rule_group_by(rule)
        self._window_seconds = rule_window_seconds(rule)
        self._steps: tuple[tuple[str, Any], ...] = rule.spec["steps"]
        self._attempts: dict[tuple[str, ...], list[_Attempt]] = defaultdict(list)

    def process_event(self, event: dict[str, Any]) -> Detection | None:
        key = extract_group_key(event, self._group_by)
        if key is None:
            return None

        now = event_epoch(event)
        attempts = [a for a in self._attempts[key] if (now - a.started_at) <= self._window_seconds]

        completed: _Attempt | None = None
        for attempt in attempts:
            if completed is not None:
                break
            step_name, condition = self._steps[attempt.next_index]
            if now < attempt.last_matched_at:
                continue  # events processed out of chronological order can't extend a sequence
            if evaluate_direct_condition(event, condition):
                event_id = str(event.get("event_id", ""))
                attempt.next_index += 1
                attempt.last_matched_at = now
                if event_id:
                    attempt.matched_event_ids.append(event_id)
                if attempt.next_index == len(self._steps):
                    completed = attempt

        first_name, first_condition = self._steps[0]
        if evaluate_direct_condition(event, first_condition):
            event_id = str(event.get("event_id", ""))
            attempts.append(
                _Attempt(started_at=now, next_index=1, matched_event_ids=[event_id] if event_id else [], last_matched_at=now)
            )

        if completed is not None:
            self._attempts[key] = []
            return Detection(
                rule_id=self.rule.rule_id,
                rule_version=self.rule.version,
                rule_type=self.rule.rule_type,
                title=self.rule.title,
                level=self.rule.level,
                entity=group_key_to_entity(self._group_by, key),
                matched_event_ids=tuple(completed.matched_event_ids),
                evidence_summary=f"{self.rule.title}: sequence {[n for n, _ in self._steps]} completed in order within {self._window_seconds:.0f}s",
                mitre_mapping=self.rule.mitre_mapping,
                timestamp=now,
                detail={"steps": [n for n, _ in self._steps]},
            )

        self._attempts[key] = attempts[-_MAX_CONCURRENT_ATTEMPTS:]
        return None
