"""Shared utilities every stateful executor (`threshold.py`/`correlation.py`/
`sequence.py`/`temporal.py`/`behavioral.py`) builds on: event timestamp
parsing and group-by key extraction — reimplemented here in the same shape
as `threat-detection-engine/detection/behavior_engine.py`'s `event_epoch`,
per this project's per-service isolation convention, not imported.

Design decision — one instance per rule, not one shared engine-wide window
store: each stateful executor class is constructed with the `Rule` it
executes and owns its own `_windows` dict keyed by the rule's `group_by`
tuple. This mirrors `BehaviorDetector`'s own instance-per-detector
design and keeps state scoping obvious — a THRESHOLD rule's window for
host `h1` can never be confused with a different THRESHOLD rule's window
for the same host.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from ..field_resolver import resolve_field
from ..models import Rule


def event_epoch(event: dict[str, Any]) -> float:
    ts = event.get("timestamp")
    if not ts:
        return time.time()
    try:
        return datetime.fromisoformat(str(ts).replace("Z", "+00:00")).timestamp()
    except ValueError:
        return time.time()


@dataclass(frozen=True)
class WindowEntry:
    at: float
    event: dict[str, Any]


def extract_group_key(event: dict[str, Any], group_by: tuple[str, ...]) -> tuple[str, ...] | None:
    """`None` means this event doesn't belong to any group (a required
    group-by field is absent) -- a normal, silent non-match, not an error;
    plenty of events legitimately don't carry every field a rule cares
    about (e.g. a rule grouping by `user` sees no match from a `user:
    null` system event)."""
    values = []
    for field_name in group_by:
        value = resolve_field(event, field_name)
        if value is None:
            return None
        values.append(str(value))
    return tuple(values)


def group_key_to_entity(group_by: tuple[str, ...], key: tuple[str, ...]) -> dict[str, str]:
    return dict(zip(group_by, key))


def rule_group_by(rule: Rule) -> tuple[str, ...]:
    return tuple(rule.spec["group_by"])


def rule_window_seconds(rule: Rule) -> float:
    return float(rule.spec["window_seconds"])
