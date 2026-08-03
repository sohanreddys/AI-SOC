"""Orchestrates every enabled rule against a stream of events: dispatches
stateless rules through `engine/stateless.py` directly, and builds one
stateful executor instance per stateful rule (each owning its own sliding-
window state, per `engine/base.py`'s own docstring on why state is
scoped per rule, not shared).
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from .engine.base import event_epoch
from .engine.behavioral import BehavioralExecutor
from .engine.correlation import CorrelationExecutor
from .engine.sequence import SequenceExecutor
from .engine.stateless import evaluate_stateless_rule
from .engine.temporal import TemporalExecutor
from .engine.threshold import ThresholdExecutor
from .models import Detection, Rule, RuleStatus, RuleType

_STATEFUL_EXECUTOR_CLASSES = {
    RuleType.THRESHOLD: ThresholdExecutor,
    RuleType.CORRELATION: CorrelationExecutor,
    RuleType.SEQUENCE: SequenceExecutor,
    RuleType.TEMPORAL: TemporalExecutor,
    RuleType.BEHAVIORAL: BehavioralExecutor,
}


def build_stateful_executor(rule: Rule):
    """Public so `rule_tester.py`/`simulator.py` can build a fresh,
    single-rule executor instance without going through a full
    `ExecutionEngine` -- both need exactly this dispatch, not a whole
    multi-rule engine."""
    executor_cls = _STATEFUL_EXECUTOR_CLASSES.get(rule.rule_type)
    if executor_cls is None:
        raise ValueError(f"no executor registered for rule type {rule.rule_type!r}")
    return executor_cls(rule)


class ExecutionEngine:
    def __init__(self, rules: list[Rule]) -> None:
        enabled = [r for r in rules if r.is_enabled()]
        self.stateless_rules: list[Rule] = [r for r in enabled if r.is_stateless()]
        self._stateful_executors = [build_stateful_executor(r) for r in enabled if not r.is_stateless()]

    @classmethod
    def from_store(cls, store: Any) -> "ExecutionEngine":
        return cls(store.list_rules(status=RuleStatus.ENABLED))

    def process_event(self, event: dict[str, Any]) -> list[Detection]:
        detections: list[Detection] = []
        for rule in self.stateless_rules:
            detection = evaluate_stateless_rule(rule, event)
            if detection is not None:
                detections.append(detection)
        for executor in self._stateful_executors:
            detection = executor.process_event(event)
            if detection is not None:
                detections.append(detection)
        return detections

    def process_events(self, events: Iterable[dict[str, Any]]) -> list[Detection]:
        """Batch entry point (used by the simulator and by tests) --
        events are sorted chronologically first, since every stateful
        executor's window/sequence-ordering logic assumes it's seeing
        events in time order, the same assumption a real streaming
        deployment's event source (a log tailer, a Kafka consumer)
        already satisfies by construction."""
        detections: list[Detection] = []
        for event in sorted(events, key=event_epoch):
            detections.extend(self.process_event(event))
        return detections

    @property
    def rule_count(self) -> int:
        return len(self.stateless_rules) + len(self._stateful_executors)


def run_rule_over_events(rule: Rule, events: Iterable[dict[str, Any]]) -> list[Detection]:
    """Runs one rule over a chronologically-sorted event stream,
    regardless of the rule's own stored enabled/disabled status -- the
    shared single-rule building block `rule_tester.py` (synthetic
    fixtures) and `simulator.py` (real historical data) both use. A rule
    being tested or simulated is deliberately independent of whether it's
    currently live: that's exactly the point of testing a disabled
    candidate rule before ever enabling it."""
    ordered = sorted(events, key=event_epoch)
    if rule.is_stateless():
        detections = []
        for event in ordered:
            detection = evaluate_stateless_rule(rule, event)
            if detection is not None:
                detections.append(detection)
        return detections

    executor = build_stateful_executor(rule)
    detections = []
    for event in ordered:
        detection = executor.process_event(event)
        if detection is not None:
            detections.append(detection)
    return detections
