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
import os
import signal
import sys
import threading
from pathlib import Path

from detection.behavior_engine import BehaviorEngine
from detection.behaviors import ALL_BEHAVIORS
from detection.engine import DetectionEngine
from detection.kafka_publisher import DEFAULT_TOPIC, KafkaDetectionPublisher
from detection.rule_engine import RuleEngine
from detection.rules import ALL_RULES
from detection.sink import RotatingJSONLWriter

logger = logging.getLogger("detection.main")


def _env_bool(name: str, default: bool) -> bool:
    # Same truthy-string convention soar_engine/config.py's kafka_enabled()
    # already uses -- reused here rather than inventing a second one, even
    # though this service otherwise has no env-var-reading precedent of
    # its own (confirmed by inspection: every other option here is a pure
    # argparse flag with a hardcoded default). Kafka config specifically
    # is the one thing that genuinely needs to match soar-engine's own
    # AISOC_KAFKA_* values across the docker-compose deployment, which
    # argparse flags alone can't do without an operator setting the same
    # value twice.
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="AI-SOC threat detection engine")
    parser.add_argument("--mode", choices=["once", "follow"], default="follow")
    parser.add_argument("--input-dir", default=str(Path(__file__).parent / "../../logs/normalized"))
    parser.add_argument("--watch-filename", default="normalized_events.jsonl", help="file to tail in --mode follow")
    parser.add_argument("--output-dir", default=str(Path(__file__).parent / "../../logs/detections"))
    parser.add_argument("--output-basename", default="detections")
    parser.add_argument("--from-start", action="store_true", default=True)
    parser.add_argument("--log-level", default="INFO")
    # File 14 -- disabled by default (AISOC_KAFKA_ENABLED unset ->
    # False), matching this project's "optional infra degrades
    # gracefully" convention. Same AISOC_KAFKA_BOOTSTRAP_SERVERS/
    # AISOC_KAFKA_TOPIC variable names soar-engine's own File 13 config
    # already uses -- one shared docker-compose value per variable, not
    # a second producer-specific name.
    parser.add_argument("--kafka-enabled", action="store_true", default=_env_bool("AISOC_KAFKA_ENABLED", False))
    parser.add_argument("--kafka-bootstrap-servers", default=os.environ.get("AISOC_KAFKA_BOOTSTRAP_SERVERS", "localhost:9092"))
    parser.add_argument("--kafka-topic", default=os.environ.get("AISOC_KAFKA_TOPIC", DEFAULT_TOPIC))
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=getattr(logging, args.log_level.upper(), logging.INFO),
        format="%(asctime)s %(levelname)-8s %(name)s: %(message)s",
    )

    kafka_publisher = None
    if args.kafka_enabled:
        kafka_publisher = KafkaDetectionPublisher(bootstrap_servers=args.kafka_bootstrap_servers, topic=args.kafka_topic)
        logger.info("Kafka publishing enabled: topic=%s bootstrap_servers=%s", args.kafka_topic, args.kafka_bootstrap_servers)

    sink = RotatingJSONLWriter(directory=args.output_dir, base_filename=args.output_basename)
    engine = DetectionEngine(
        rule_engine=RuleEngine(ALL_RULES),
        behavior_engine=BehaviorEngine(ALL_BEHAVIORS),
        sink=sink,
        kafka_publisher=kafka_publisher,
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
        if kafka_publisher is not None:
            kafka_publisher.flush()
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
        if kafka_publisher is not None:
            kafka_publisher.flush()
        logger.info(
            "stopped: %d events, %d detections, %d parse errors",
            engine.events_processed,
            engine.detections_emitted,
            engine.parse_errors,
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
