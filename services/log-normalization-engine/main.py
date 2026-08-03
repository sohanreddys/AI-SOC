"""Entry point.

    python main.py --mode once   --input-dir ../../logs/raw --output-dir ../../logs/normalized
    python main.py --mode follow --input-dir ../../logs/raw --output-dir ../../logs/normalized

`--mode once` processes whatever's already on disk and exits (grading,
backfill, CI). `--mode follow` (the default) tails the collection engine's
live output file continuously — this is the 24/7 deployment mode, meant to
run as its own long-lived process/service alongside the collection engine's,
the same way Phase 0's architecture has ingestion and stream-processing as
separately deployable components.
"""

from __future__ import annotations

import argparse
import logging
import signal
import sys
import threading
from pathlib import Path

from normalizer.engine import NormalizationEngine
from normalizer.parsers import REGISTRY
from normalizer.sink import RotatingJSONLWriter

logger = logging.getLogger("normalizer.main")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="AI-SOC log normalization engine")
    parser.add_argument("--mode", choices=["once", "follow"], default="follow")
    parser.add_argument("--input-dir", default=str(Path(__file__).parent / "../../logs/raw"))
    parser.add_argument("--watch-filename", default="events.jsonl", help="file to tail in --mode follow")
    parser.add_argument("--output-dir", default=str(Path(__file__).parent / "../../logs/normalized"))
    parser.add_argument("--output-basename", default="normalized_events")
    parser.add_argument("--from-start", action="store_true", default=True)
    parser.add_argument("--log-level", default="INFO")
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=getattr(logging, args.log_level.upper(), logging.INFO),
        format="%(asctime)s %(levelname)-8s %(name)s: %(message)s",
    )

    sink = RotatingJSONLWriter(directory=args.output_dir, base_filename=args.output_basename)
    engine = NormalizationEngine(registry=REGISTRY, sink=sink)

    if args.mode == "once":
        count = engine.run_once(args.input_dir)
        logger.info(
            "processed %d line(s): %d normalized, %d errors",
            count,
            engine.processed_count,
            engine.error_count,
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
            "stopped: %d normalized, %d errors", engine.processed_count, engine.error_count
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
