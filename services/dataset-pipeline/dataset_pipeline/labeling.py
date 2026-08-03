# Automatic labeling by construction, not inference: an event's label is
# "whichever CollectionWindow's [start_time, end_time] its timestamp falls
# inside" — a deterministic lookup, not a heuristic or a model prediction.
# An event whose timestamp falls outside every known window gets no label
# at all and is dropped, rather than guessed at — a dataset with a
# confidently-wrong label is worse than a slightly smaller dataset with
# only confident ones.

from __future__ import annotations

import uuid
from typing import Any, Iterable, Mapping

from .models import CollectionWindow, LabeledEvent


def label_event(event: Mapping[str, Any], windows: list[CollectionWindow]) -> LabeledEvent | None:
    timestamp = str(event.get("timestamp", ""))
    if not timestamp:
        return None
    matching = [w for w in windows if w.contains(timestamp)]
    if not matching:
        return None
    # Windows are recorded sequentially by CollectionOrchestrator and
    # shouldn't overlap, but if they ever do, the most recently started
    # window is the more specific match.
    window = max(matching, key=lambda w: w.start_time)

    event_id = str(event.get("event_id") or event.get("id") or uuid.uuid4())
    mitre_mapping = event.get("mitre_mapping") or []
    return LabeledEvent(
        event_id=event_id,
        timestamp=timestamp,
        host=str(event.get("host", "")),
        source=str(event.get("source", "")),
        event_type=str(event.get("event_type", "unknown")),
        severity=str(event.get("severity", "info")),
        description=str(event.get("description", "")),
        risk_score=float(event.get("risk_score", 0.0) or 0.0),
        raw=dict(event),
        label=window.label,
        category=window.category,
        is_malicious=(window.category == "attack"),
    )


def label_events(events: Iterable[Mapping[str, Any]], windows: list[CollectionWindow]) -> list[LabeledEvent]:
    labeled = (label_event(event, windows) for event in events)
    return [event for event in labeled if event is not None]
