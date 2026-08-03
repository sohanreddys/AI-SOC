"""Wires input -> RuleEngine + BehaviorEngine -> output together.

Design decision — every normalized event goes through *both* engines, not
one or the other: a rule and a behavior detector can legitimately both
have something to say about the same event (a LaunchAgents write is an
instant `PERSIST-001` rule hit *and* one of the two signals
`BEHAVIOR-MALWARE-001` is accumulating toward a dropper-then-beacon
finding). Routing events to only one engine based on some upfront
classification would mean guessing which engine "owns" a given event
before knowing what either engine would conclude — simpler and more
correct to just ask both, every time, and let each independently decide if
it has something to report.

Design decision — malformed input degrades to a skip-and-log, not a crash,
mirroring every prior stage in this pipeline: a line that isn't valid JSON,
or a normalized event whose `source`/`event_type` don't match anything
either engine recognizes, simply produces zero detections for that line.
There's no equivalent of Phase 3's "error event" placeholder here, on
purpose — a detection engine's output is a set of *findings*; manufacturing
a synthetic "normalization_error"-style detection for a line that wasn't
actually a security event would just be noise in the alert queue.
"""

from __future__ import annotations

import json
import logging
import threading
from pathlib import Path
from typing import Any

from .behavior_engine import BehaviorEngine
from .file_tail import FileTailer
from .models import Detection
from .rule_engine import RuleEngine
from .sink import RotatingJSONLWriter

logger = logging.getLogger("detection.engine")


class DetectionEngine:
    def __init__(self, rule_engine: RuleEngine, behavior_engine: BehaviorEngine, sink: RotatingJSONLWriter):
        self.rule_engine = rule_engine
        self.behavior_engine = behavior_engine
        self.sink = sink
        self.events_processed = 0
        self.detections_emitted = 0
        self.parse_errors = 0

    def run_once(self, input_dir: str | Path, glob_pattern: str = "*.jsonl") -> int:
        input_dir = Path(input_dir)
        count = 0
        for path in sorted(input_dir.glob(glob_pattern)):
            with open(path, "r") as fh:
                for line in fh:
                    line = line.strip()
                    if line:
                        self._process_line(line)
                        count += 1
        self.sink.flush()
        return count

    def run_forever(self, watch_path: str | Path, stop_event: threading.Event, from_start: bool = True) -> None:
        tailer = FileTailer(watch_path, from_start=from_start, poll_interval=0.5)
        for line in tailer.lines(stop_check=lambda: stop_event.is_set()):
            self._process_line(line)
        self.sink.flush()

    def _process_line(self, raw_line: str) -> None:
        try:
            event = json.loads(raw_line)
        except json.JSONDecodeError:
            self.parse_errors += 1
            logger.warning("skipping malformed input line (invalid JSON)")
            return

        self.events_processed += 1
        detections: list[Detection] = []
        detections.extend(self.rule_engine.evaluate(event))
        detections.extend(self.behavior_engine.evaluate(event))

        for detection in detections:
            self.sink.write(detection)
            self.detections_emitted += 1
