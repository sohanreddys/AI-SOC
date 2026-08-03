"""Finds one detection (by `detection_id`) and its originating normalized
event (by following `evidence[0]["event_id"]`) out of the shared JSONL
logs -- the same "read the published file contract, not another
service's internals" principle `soc-dashboard-api/app/config.py`'s own
docstring states, applied here to the two files this lookup needs.

Design decision — linear scan, not an index: matches this project's
existing scale assumption (the same one `soc-dashboard-api`'s own
`DataStore` makes for its JSONL reads) -- a demo/development-scale SOC
dataset, not an internet-scale one. Building a real index would be
premature optimization for a scale this project doesn't operate at
today; a documented, real follow-up if it ever does.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def find_detection(detections_path: Path, detection_id: str) -> dict[str, Any] | None:
    if not detections_path.exists():
        return None
    with open(detections_path) as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                continue
            if record.get("detection_id") == detection_id:
                return record
    return None


def find_normalized_event(normalized_path: Path, event_id: str) -> dict[str, Any] | None:
    if not normalized_path.exists():
        return None
    with open(normalized_path) as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                continue
            if record.get("event_id") == event_id:
                return record
    return None


def find_detection_and_event(
    detections_path: Path, normalized_path: Path, detection_id: str
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    detection = find_detection(detections_path, detection_id)
    if detection is None:
        return None, None

    evidence = detection.get("evidence") or []
    if not evidence:
        return detection, None

    event_id = evidence[0].get("event_id")
    if not event_id:
        return detection, None

    return detection, find_normalized_event(normalized_path, event_id)
