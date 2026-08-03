"""Long-running service entrypoint -- `python -m streaming_sdk.service_main <role>`.

One image, one entrypoint, six roles selected by `command:` in
docker-compose.yml (`bootstrap`, `bridge`, `normalizer`, `detector`,
`ai`, `alert`) -- the same "one Dockerfile, several Compose services
differing only in CMD" pattern already used for the rest of this
project's lightweight Python engines, rather than building six nearly-
identical images.
"""

from __future__ import annotations

import argparse
import logging
import os
import signal
import threading

logger = logging.getLogger("streaming_sdk.service_main")


def _install_signal_handlers(stop: threading.Event) -> None:
    def _handle(signum, _frame) -> None:
        logger.info("received signal %d, shutting down", signum)
        stop.set()

    signal.signal(signal.SIGINT, _handle)
    signal.signal(signal.SIGTERM, _handle)


def run_bootstrap(_args: argparse.Namespace) -> None:
    from .admin import ensure_topics

    result = ensure_topics()
    for name, outcome in sorted(result.items()):
        logger.info("%s: %s", name, outcome)
    if any(v.startswith("error") for v in result.values()):
        raise SystemExit(1)


def run_bridge(args: argparse.Namespace) -> None:
    """Tails the exact, deterministic active filename(s)
    `RotatingJSONLWriter` writes to (`{base_filename}.jsonl` -- see
    `endpoint-telemetry-framework/etf/sink.py` and
    `log-collection-engine/engine/sink.py`, both the same design),
    never a glob: a glob only matches files that already exist at the
    moment it's evaluated, so evaluating it once at startup (before a
    collector has written its first event, the common case on a fresh
    deployment) would silently miss the file forever once it appears --
    `FileTailer` already polls for a still-missing path and follows
    rotation by inode, so pointing it at the known filename directly is
    both simpler and correct where a one-shot glob would not be.
    """
    from .adapters.collector_bridge import CollectorBridge

    logs_dir = os.environ.get("AISOC_LOGS_DIR", "/data/logs")
    paths = [os.path.join(logs_dir, "raw", name) for name in args.files.split(",")]
    logger.info("collector bridge watching: %s", paths)

    stop = threading.Event()
    _install_signal_handlers(stop)
    bridge = CollectorBridge(watch_paths=paths)
    bridge.run(stop.is_set)


def _run_stage(build_consumer_fn, group_id: str) -> None:
    stop = threading.Event()
    _install_signal_handlers(stop)
    consumer = build_consumer_fn(group_id=group_id)
    consumer.run(stop.is_set)


def run_normalizer(args: argparse.Namespace) -> None:
    from .adapters.normalizer_stage import build_consumer

    _run_stage(build_consumer, args.group_id)


def run_detector(args: argparse.Namespace) -> None:
    from .adapters.detection_stage import build_consumer

    _run_stage(build_consumer, args.group_id)


def run_ai(args: argparse.Namespace) -> None:
    from .adapters.ai_stage import build_consumer

    _run_stage(build_consumer, args.group_id)


def run_alert(args: argparse.Namespace) -> None:
    from .adapters.alert_stage import build_consumer

    _run_stage(build_consumer, args.group_id)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="streaming_sdk.service_main")
    sub = parser.add_subparsers(dest="role", required=True)

    sub.add_parser("bootstrap", help="idempotently create every topic, then exit").set_defaults(func=run_bootstrap)

    bridge_parser = sub.add_parser("bridge", help="tail collector JSONL output onto aisoc.raw.events")
    bridge_parser.add_argument(
        "--files",
        default="events.jsonl,etf_events.jsonl",
        help="comma-separated base filenames under {AISOC_LOGS_DIR}/raw/ -- "
        "log-collection-engine's and endpoint-telemetry-framework's default sink filenames",
    )
    bridge_parser.set_defaults(func=run_bridge)

    for role, fn in (("normalizer", run_normalizer), ("detector", run_detector), ("ai", run_ai), ("alert", run_alert)):
        p = sub.add_parser(role, help=f"run the {role} consumer stage")
        p.add_argument("--group-id", default=f"{role}-stage")
        p.set_defaults(func=fn)

    return parser


def main() -> None:
    logging.basicConfig(level=os.environ.get("AISOC_LOG_LEVEL", "INFO"), format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    args = build_parser().parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
