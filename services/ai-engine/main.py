"""Entry point.

    # Train all four classical models from real (or synthetic) captured data
    python main.py train --events ../../logs/normalized/normalized_events.jsonl \
                          --detections ../../logs/detections/detections.jsonl \
                          --models-dir models

    # One-shot: process whatever's already in logs/normalized/ and logs/detections/
    python main.py run --mode once \
        --events-dir ../../logs/normalized --detections-dir ../../logs/detections \
        --output-dir ../../logs/ai_findings

    # 24/7: tail both live output files, Ctrl-C to stop
    python main.py run --mode follow \
        --events-dir ../../logs/normalized --detections-dir ../../logs/detections \
        --output-dir ../../logs/ai_findings

Same two-mode shape as every prior phase's CLI. `train` is a separate
subcommand (not a flag on `run`) because it's a fundamentally different
operation — a batch job over historical data that produces model artifacts,
run occasionally by a human or a scheduled job, not something a 24/7
service does to itself mid-stream.
"""

from __future__ import annotations

import argparse
import json
import logging
import signal
import sys
import threading
from pathlib import Path

logger = logging.getLogger("ai_engine.main")


def _read_jsonl(path: Path) -> list[dict]:
    if not path.exists():
        return []
    records = []
    with open(path, "r") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return records


def cmd_train(args: argparse.Namespace) -> int:
    from ai_engine.training import train_all

    events = _read_jsonl(Path(args.events))
    detections = _read_jsonl(Path(args.detections)) if args.detections else []
    logger.info("training on %d event(s) and %d detection(s)", len(events), len(detections))

    summary = train_all(events, detections, args.models_dir)
    logger.info("training summary: %s", json.dumps(summary, default=str))
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    from ai_engine.pipeline import AIEngine, RotatingJSONLSink

    sink = RotatingJSONLSink(directory=args.output_dir)
    engine = AIEngine(
        models_dir=args.models_dir,
        sink=sink,
        enable_llm=not args.no_llm,
        enable_embeddings=not args.no_embeddings,
    )

    events_path = Path(args.events_dir) / args.events_filename
    detections_path = Path(args.detections_dir) / args.detections_filename

    if args.mode == "once":
        for event in _read_jsonl(events_path):
            engine.process_event(event)
        for detection in _read_jsonl(detections_path):
            engine.process_detection(detection)
        sink.close()
        logger.info(
            "processed %d event(s), %d detection(s), emitted %d finding(s)",
            engine.events_processed,
            engine.detections_processed,
            engine.findings_emitted,
        )
        return 0

    from ai_engine.file_tail import FileTailer

    stop_event = threading.Event()

    def handle_signal(signum, _frame) -> None:
        logger.info("received signal %s, shutting down", signal.Signals(signum).name)
        stop_event.set()

    signal.signal(signal.SIGINT, handle_signal)
    signal.signal(signal.SIGTERM, handle_signal)

    def tail_events() -> None:
        tailer = FileTailer(events_path, from_start=True, poll_interval=0.5)
        for line in tailer.lines(stop_check=lambda: stop_event.is_set()):
            try:
                engine.process_event(json.loads(line))
            except json.JSONDecodeError:
                continue

    def tail_detections() -> None:
        tailer = FileTailer(detections_path, from_start=True, poll_interval=0.5)
        for line in tailer.lines(stop_check=lambda: stop_event.is_set()):
            try:
                engine.process_detection(json.loads(line))
            except json.JSONDecodeError:
                continue

    threads = [
        threading.Thread(target=tail_events, name="tail-events", daemon=True),
        threading.Thread(target=tail_detections, name="tail-detections", daemon=True),
    ]
    for t in threads:
        t.start()
    logger.info("tailing %s and %s", events_path, detections_path)

    try:
        stop_event.wait()
    finally:
        for t in threads:
            t.join(timeout=5)
        sink.close()
        logger.info(
            "stopped: %d event(s), %d detection(s), %d finding(s)",
            engine.events_processed,
            engine.detections_processed,
            engine.findings_emitted,
        )
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="AI-SOC AI engine")
    parser.add_argument("--log-level", default="INFO")
    subparsers = parser.add_subparsers(dest="command", required=True)

    train_parser = subparsers.add_parser("train", help="train all classical models")
    train_parser.add_argument("--events", required=True, help="path to normalized_events.jsonl")
    train_parser.add_argument("--detections", default=None, help="path to detections.jsonl")
    train_parser.add_argument("--models-dir", default=str(Path(__file__).parent / "models"))
    train_parser.set_defaults(func=cmd_train)

    run_parser = subparsers.add_parser("run", help="run the AI pipeline")
    run_parser.add_argument("--mode", choices=["once", "follow"], default="follow")
    run_parser.add_argument("--events-dir", default=str(Path(__file__).parent / "../../logs/normalized"))
    run_parser.add_argument("--events-filename", default="normalized_events.jsonl")
    run_parser.add_argument("--detections-dir", default=str(Path(__file__).parent / "../../logs/detections"))
    run_parser.add_argument("--detections-filename", default="detections.jsonl")
    run_parser.add_argument("--output-dir", default=str(Path(__file__).parent / "../../logs/ai_findings"))
    run_parser.add_argument("--models-dir", default=str(Path(__file__).parent / "models"))
    run_parser.add_argument("--no-llm", action="store_true", help="disable Incident Summarization / Root Cause Analysis")
    run_parser.add_argument("--no-embeddings", action="store_true", help="disable Sentence Transformer retrieval for RCA")
    run_parser.set_defaults(func=cmd_run)

    args = parser.parse_args(argv)
    logging.basicConfig(
        level=getattr(logging, args.log_level.upper(), logging.INFO),
        format="%(asctime)s %(levelname)-8s %(name)s: %(message)s",
    )
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
