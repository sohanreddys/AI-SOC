"""CLI entrypoint: `python -m feature_store.main <command>`."""

from __future__ import annotations

import argparse
import logging
import signal
import threading

from . import extractors
from .config import load_settings
from .offline_store import OfflineFeatureStore
from .online_store import OnlineFeatureStore
from .pipeline import FeatureComputationEngine
from .registry import list_definitions

logger = logging.getLogger("feature_store.main")


def cmd_list_features(_args: argparse.Namespace) -> None:
    extractors.load_all()
    for d in sorted(list_definitions(), key=lambda d: d.name):
        windows = ",".join(w.name for w in d.windows)
        print(f"{d.name} v{d.version}  [{d.entity_type.value}]  {d.aggregation.value}  windows=({windows})  -- {d.description}")


def cmd_run(args: argparse.Namespace) -> None:
    extractors.load_all()
    settings = load_settings()
    online = OnlineFeatureStore(settings.redis)
    offline = OfflineFeatureStore(settings.offline)
    engine = FeatureComputationEngine(online_store=online, offline_store=offline)

    stop = threading.Event()

    def _handle(signum, _frame) -> None:
        logger.info("received signal %d, shutting down", signum)
        stop.set()

    signal.signal(signal.SIGINT, _handle)
    signal.signal(signal.SIGTERM, _handle)

    logger.info("feature store pipeline watching %s", args.path)
    engine.run_from_file(args.path, stop.is_set, materialize_interval=args.materialize_interval)
    logger.info("processed %d events, %d feature updates", engine.events_processed, engine.feature_updates)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="feature_store.main")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("list-features", help="print every registered feature definition").set_defaults(func=cmd_list_features)

    run_parser = sub.add_parser("run", help="tail a JSONL event file and compute features continuously")
    run_parser.add_argument("--path", required=True, help="JSONL file to tail (raw or normalized event stream)")
    run_parser.add_argument("--materialize-interval", type=float, default=60.0, help="seconds between offline snapshots")
    run_parser.set_defaults(func=cmd_run)

    return parser


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    args = build_parser().parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
