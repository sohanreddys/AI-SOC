"""Rule simulation -- "Rule simulation": dry-run a rule (a brand-new
candidate, or an edited version of an existing one) against real
historical normalized-event data, without persisting anything, so a rule
engineer can see what it *would have* matched before ever enabling it.
Distinct from `rule_tester.py` (synthetic fixtures an author writes by
hand) by running against real, messy production-shaped data -- the two
answer different questions: "does the rule do what I intended on the
cases I thought of" vs. "what does the rule actually do against real
traffic, including cases I didn't think of."

Design decision — runs regardless of the rule's stored enabled/disabled
status (via `execution_engine.run_rule_over_events`): simulating a
disabled candidate rule is the entire point of this module, and a
freshly-authored rule is disabled by default until an analyst decides
otherwise (see `custom_parser.py`/`sigma_parser.py`'s own status
handling).
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .execution_engine import run_rule_over_events
from .models import Detection, Rule


class SimulationError(ValueError):
    pass


@dataclass(frozen=True)
class SimulationReport:
    rule_id: str
    events_scanned: int
    malformed_lines_skipped: int
    detection_count: int
    distinct_entities: tuple[dict[str, str], ...]
    sample_detections: tuple[Detection, ...]
    earliest_event_at: float | None
    latest_event_at: float | None
    estimated_detections_per_day: float | None


def load_events_jsonl(path: str | Path) -> tuple[list[dict[str, Any]], int]:
    """Reads a normalized-events JSONL file into memory -- the same
    "read the whole file, this project's data scale doesn't warrant
    streaming yet" judgment call `soc-dashboard-api`'s own `DataStore`
    and `explainable-ai`'s `detection_lookup.py` already make for the
    same kind of file, documented there rather than re-justified here."""
    events: list[dict[str, Any]] = []
    malformed = 0
    file_path = Path(path)
    if not file_path.exists():
        raise SimulationError(f"no such events file: {file_path}")
    with open(file_path) as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                malformed += 1
                continue
            if isinstance(record, dict):
                events.append(record)
            else:
                malformed += 1
    return events, malformed


def simulate_rule(rule: Rule, events: list[dict[str, Any]], *, sample_size: int = 10) -> SimulationReport:
    from .engine.base import event_epoch

    detections = run_rule_over_events(rule, events)

    seen_entities: list[dict[str, str]] = []
    seen_keys: set[tuple[tuple[str, str], ...]] = set()
    for d in detections:
        if not d.entity:
            continue
        key = tuple(sorted(d.entity.items()))
        if key not in seen_keys:
            seen_keys.add(key)
            seen_entities.append(d.entity)

    timestamps = [event_epoch(e) for e in events] if events else []
    earliest = min(timestamps) if timestamps else None
    latest = max(timestamps) if timestamps else None

    estimated_per_day = None
    if earliest is not None and latest is not None and latest > earliest:
        span_days = (latest - earliest) / 86400.0
        if span_days > 0:
            estimated_per_day = len(detections) / span_days

    return SimulationReport(
        rule_id=rule.rule_id,
        events_scanned=len(events),
        malformed_lines_skipped=0,
        detection_count=len(detections),
        distinct_entities=tuple(seen_entities),
        sample_detections=tuple(detections[:sample_size]),
        earliest_event_at=earliest,
        latest_event_at=latest,
        estimated_detections_per_day=estimated_per_day,
    )


def simulate_rule_against_file(rule: Rule, events_path: str | Path, *, sample_size: int = 10) -> SimulationReport:
    events, malformed = load_events_jsonl(events_path)
    report = simulate_rule(rule, events, sample_size=sample_size)
    return SimulationReport(**{**report.__dict__, "malformed_lines_skipped": malformed})
