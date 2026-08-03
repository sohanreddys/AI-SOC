"""BEHAVIORAL rule executor -- a boolean expression over several
*aggregated metrics* computed for one entity within a window (e.g.
`"persistence_writes >= 1 and network_connections >= 5"`). The
generalization of what `threat-detection-engine/behaviors/*.py` hardcodes
in Python per category (see that module's own docstring), made
data-driven and YAML-authorable: each metric is just a count of events
matching its own condition within the window, and `rule:` combines them
with the same restricted boolean-expression evaluator `expr_eval.py`
defines (used by both this executor and `validator.py`, which checks the
expression only references declared metrics before a rule is ever run).

Design decision — every metric counts matching events, nothing else: no
sum/average/min/max aggregate types. The metrics this platform's own
sample rules and the categories `threat-detection-engine` hardcodes
(persistence writes, network connections, failed logins...) are all
naturally expressed as "how many things happened" -- adding aggregate
types nothing here actually needs would be speculative generality, not a
real requirement.
"""

from __future__ import annotations

from collections import defaultdict, deque
from typing import Any

from ..condition_eval import evaluate_direct_condition
from ..expr_eval import compile_bool_expr, eval_bool_expr
from ..models import Detection, Rule
from .base import WindowEntry, event_epoch, extract_group_key, group_key_to_entity, rule_group_by, rule_window_seconds


class BehavioralExecutor:
    def __init__(self, rule: Rule) -> None:
        self.rule = rule
        self._group_by = rule_group_by(rule)
        self._window_seconds = rule_window_seconds(rule)
        self._metrics: tuple[tuple[str, Any], ...] = rule.spec["metrics"]
        self._expression = compile_bool_expr(rule.spec["expression"])
        self._windows: dict[tuple[str, ...], dict[str, deque[WindowEntry]]] = defaultdict(lambda: defaultdict(deque))
        self._last_fired: dict[tuple[str, ...], float] = {}

    def process_event(self, event: dict[str, Any]) -> Detection | None:
        key = extract_group_key(event, self._group_by)
        if key is None:
            return None

        now = event_epoch(event)
        metric_windows = self._windows[key]
        matched_any = False
        for name, condition in self._metrics:
            if evaluate_direct_condition(event, condition):
                metric_windows[name].append(WindowEntry(at=now, event=event))
                matched_any = True
        if not matched_any:
            return None

        for window in metric_windows.values():
            self._prune(window, now)

        env = {name: float(len(metric_windows.get(name, ()))) for name, _ in self._metrics}
        if not eval_bool_expr(self._expression, env):
            return None

        last_fired = self._last_fired.get(key)
        if last_fired is not None and (now - last_fired) < self._window_seconds:
            return None
        self._last_fired[key] = now

        seen_ids: set[str] = set()
        event_ids: list[str] = []
        for name, _ in self._metrics:
            for entry in metric_windows.get(name, ()):
                eid = str(entry.event.get("event_id", ""))
                if eid and eid not in seen_ids:
                    seen_ids.add(eid)
                    event_ids.append(eid)

        metric_summary = ", ".join(f"{name}={int(env[name])}" for name, _ in self._metrics)
        return Detection(
            rule_id=self.rule.rule_id,
            rule_version=self.rule.version,
            rule_type=self.rule.rule_type,
            title=self.rule.title,
            level=self.rule.level,
            entity=group_key_to_entity(self._group_by, key),
            matched_event_ids=tuple(event_ids),
            evidence_summary=f"{self.rule.title}: {metric_summary} satisfies '{self.rule.spec['expression']}' within {self._window_seconds:.0f}s",
            mitre_mapping=self.rule.mitre_mapping,
            timestamp=now,
            detail={"metrics": {name: env[name] for name, _ in self._metrics}},
        )

    def _prune(self, window: deque[WindowEntry], now: float) -> None:
        while window and (now - window[0].at) > self._window_seconds:
            window.popleft()
