"""Entry point.

    python main.py --mode once   --input-dir ../../logs/normalized --output-dir ../../logs/detections
    python main.py --mode follow --input-dir ../../logs/normalized --output-dir ../../logs/detections

Same two-mode shape as the normalization engine's `main.py`: `once` for
grading/backfill/CI, `follow` for the 24/7 deployment — this is Phase 4 in
the same file-based pipeline as Phases 2 and 3, tailing
`logs/normalized/normalized_events.jsonl`.
"""

from __future__ import annotations

import argparse
import logging
import signal
import sys
import threading
from pathlib import Path

from detection.behavior_engine import BehaviorEngine
from detection.behaviors import ALL_BEHAVIORS
from detection.engine import DetectionEngine
from detection.rule_engine import RuleEngine
from detection.rules import ALL_RULES
from detection.sink import RotatingJSONLWriter

logger = logging.getLogger("detection.main")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="AI-SOC threat detection engine")
    parser.add_argument("--mode", choices=["once", "follow"], default="follow")
    parser.add_argument("--input-dir", default=str(Path(__file__).parent / "../../logs/normalized"))
    parser.add_argument("--watch-filename", default="normalized_events.jsonl", help="file to tail in --mode follow")
    parser.add_argument("--output-dir", default=str(Path(__file__).parent / "../../logs/detections"))
    parser.add_argument("--output-basename", default="detections")
    parser.add_argument("--from-start", action="store_true", default=True)
    parser.add_argument("--log-level", default="INFO")
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=getattr(logging, args.log_level.upper(), logging.INFO),
        format="%(asctime)s %(levelname)-8s %(name)s: %(message)s",
    )

    sink = RotatingJSONLWriter(directory=args.output_dir, base_filename=args.output_basename)
    engine = DetectionEngine(
        rule_engine=RuleEngine(ALL_RULES),
        behavior_engine=BehaviorEngine(ALL_BEHAVIORS),
        sink=sink,
    )

    if args.mode == "once":
        count = engine.run_once(args.input_dir)
        logger.info(
            "processed %d line(s): %d events, %d detections, %d parse errors",
            count,
            engine.events_processed,
            engine.detections_emitted,
            engine.parse_errors,
        )
        sink.close()
        return 0

    stop_event = threading.Event()

    def handle_signal(signum, _frame) -> None:
        logger.info("received signal %s, shutting down", signal.Signals(signum).name)
        stop_event.set()

    signal.signal(signal.SIGINT, handle_signal)
    signal.signal(signal.SIGTERM, handle_signal)

    watch_path = Path(args.input_dir) / args.watch_filename
    logger.info("tailing %s -> %s/%s.jsonl", watch_path, args.output_dir, args.output_basename)
    try:
        engine.run_forever(watch_path, stop_event, from_start=args.from_start)
    finally:
        sink.close()
        logger.info(
            "stopped: %d events, %d detections, %d parse errors",
            engine.events_processed,
            engine.detections_emitted,
            engine.parse_errors,
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
