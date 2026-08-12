"""CLI entrypoint: `run` (tail the normalized event stream and score
entities continuously), `train` (fit each entity type's Isolation Forest
from a historical event log), `score` (replay an event log and print the
resulting scores -- for manual verification, no store side effects on
the live baselines beyond what a real `run` would also do)."""

from __future__ import annotations

import argparse
import json
import logging
import signal
import sys
import threading
from pathlib import Path

from ueba_engine.baseline import DEFAULT_ALPHA
from ueba_engine.bootstrap import ensure_realistic_entities_seeded
from ueba_engine.config import default_db_path
from ueba_engine.engine import UEBAEngine
from ueba_engine.file_tail import FileTailer
from ueba_engine.isolation_forest import MIN_TRAINING_WINDOWS
from ueba_engine.store import UEBAStore

DEFAULT_EVENTS_PATH = Path(__file__).parent / "../../logs/normalized/normalized_events.jsonl"
DEFAULT_MODELS_DIR = Path(__file__).parent / "data" / "models"

logger = logging.getLogger("ueba_engine")


def _build_engine(args: argparse.Namespace) -> tuple[UEBAStore, UEBAEngine]:
    store = UEBAStore(args.db)
    engine = UEBAEngine(store, models_dir=Path(args.models_dir), window_seconds=args.window_seconds, alpha=args.alpha)
    return store, engine


def cmd_run(args: argparse.Namespace) -> int:
    store, engine = _build_engine(args)
    engine.load_models()

    if ensure_realistic_entities_seeded(engine):
        logger.info("seeded a realistic development fleet -- UEBA dashboard now has real data to show")

    stop_event = threading.Event()

    def _handle_signal(signum, frame):
        logger.info("received signal %s, shutting down", signum)
        stop_event.set()

    signal.signal(signal.SIGINT, _handle_signal)
    signal.signal(signal.SIGTERM, _handle_signal)

    tailer = FileTailer(args.events_path, from_start=args.from_start)
    logger.info("tailing %s", args.events_path)
    processed = 0
    for line in tailer.lines(stop_check=stop_event.is_set):
        line = line.strip()
        if not line:
            continue
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            logger.warning("skipping malformed JSON line")
            continue
        processed += 1
        for score in engine.ingest_event(event):
            if score.total_score > 0:
                logger.info(
                    "scored %s/%s: %.1f (%d finding(s))",
                    score.entity_type.value, score.entity_id, score.total_score, len(score.findings),
                )

    logger.info("flushing open windows before exit")
    for score in engine.flush():
        logger.info("final score %s/%s: %.1f", score.entity_type.value, score.entity_id, score.total_score)
    logger.info("processed %d event(s), shutting down", processed)
    store.close()
    return 0


def cmd_train(args: argparse.Namespace) -> int:
    store, engine = _build_engine(args)

    def _read_events():
        with open(args.events_path) as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    yield json.loads(line)
                except json.JSONDecodeError:
                    continue

    windows_by_type = engine.collect_training_windows(_read_events())
    for entity_type, windows in windows_by_type.items():
        if len(windows) < MIN_TRAINING_WINDOWS:
            logger.warning("skipping %s: only %d window(s), need >= %d", entity_type.value, len(windows), MIN_TRAINING_WINDOWS)
            continue
        engine.train_isolation_forest(entity_type, windows)
        logger.info("trained %s on %d window(s)", entity_type.value, len(windows))
    store.close()
    return 0


def cmd_score(args: argparse.Namespace) -> int:
    store, engine = _build_engine(args)
    engine.load_models()
    with open(args.events_path) as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            event = json.loads(line)
            for score in engine.ingest_event(event):
                print(json.dumps({
                    "entity_type": score.entity_type.value, "entity_id": score.entity_id,
                    "total_score": score.total_score, "findings": [f.title for f in score.findings],
                }))
    for score in engine.flush():
        print(json.dumps({"entity_type": score.entity_type.value, "entity_id": score.entity_id, "total_score": score.total_score}))
    store.close()
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="AI-SOC UEBA engine")
    parser.add_argument("--log-level", default="INFO")
    parser.add_argument("--db", default=str(default_db_path()))
    parser.add_argument("--models-dir", default=str(DEFAULT_MODELS_DIR))
    parser.add_argument("--window-seconds", type=float, default=300.0)
    parser.add_argument("--alpha", type=float, default=DEFAULT_ALPHA)
    subparsers = parser.add_subparsers(dest="command", required=True)

    run_parser = subparsers.add_parser("run", help="tail the normalized event stream and score entities continuously")
    run_parser.add_argument("--events-path", default=str(DEFAULT_EVENTS_PATH))
    run_parser.add_argument("--from-start", action="store_true")
    run_parser.set_defaults(func=cmd_run)

    train_parser = subparsers.add_parser("train", help="fit each entity type's Isolation Forest from a historical event log")
    train_parser.add_argument("--events-path", default=str(DEFAULT_EVENTS_PATH))
    train_parser.set_defaults(func=cmd_train)

    score_parser = subparsers.add_parser("score", help="replay an event log and print the resulting scores")
    score_parser.add_argument("--events-path", required=True)
    score_parser.set_defaults(func=cmd_score)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logging.basicConfig(level=args.log_level, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
