"""CLI entrypoint: `python -m model_monitor.main <command>`."""

from __future__ import annotations

import argparse
import json
import logging
import os
import signal
import threading
import time
from pathlib import Path

from .bootstrap import ensure_default_model_registered
from .models import DeploymentStage
from .pipeline import MonitoringService
from .registry import ModelRegistry
from .retraining import RetrainingTriggerEngine
from .store import MetricsStore

logger = logging.getLogger("model_monitor.main")


def _default_data_dir() -> Path:
    # /data/model_monitor is only writable inside the container this
    # service's own Dockerfile builds (docker-compose.yml always sets
    # AISOC_MODEL_MONITOR_DATA_DIR explicitly, so this default never
    # actually runs there). Outside Docker, with no env var set, fall
    # back to this service's own repo-relative data/ dir -- the same
    # path soc-dashboard-api/app/config.py's load_model_monitor_paths()
    # already defaults to on its side, so an unconfigured local run of
    # both services agrees on the same files with zero setup.
    env_value = os.environ.get("AISOC_MODEL_MONITOR_DATA_DIR")
    if env_value:
        return Path(env_value)
    return Path(__file__).resolve().parent.parent / "data"


def _build_service(data_dir: Path) -> MonitoringService:
    registry = ModelRegistry(data_dir / "registry.db")
    store = MetricsStore(data_dir / "metrics.db")
    return MonitoringService(registry, store, RetrainingTriggerEngine())


def cmd_register(args: argparse.Namespace) -> None:
    registry = ModelRegistry(_default_data_dir() / "registry.db")
    metrics = json.loads(args.metrics) if args.metrics else {}
    version = registry.register_version(args.model_name, args.artifact_path, metrics)
    print(f"registered {args.model_name} v{version.version} (stage={version.stage.value})")
    registry.close()


def cmd_promote(args: argparse.Namespace) -> None:
    registry = ModelRegistry(_default_data_dir() / "registry.db")
    version = registry.promote(args.model_name, args.version, DeploymentStage(args.stage), args.canary_pct)
    print(f"promoted {args.model_name} v{version.version} -> {version.stage.value}")
    registry.close()


def cmd_list(args: argparse.Namespace) -> None:
    registry = ModelRegistry(_default_data_dir() / "registry.db")
    for v in registry.list_versions(args.model_name):
        print(f"v{v.version}  [{v.stage.value}]  {v.artifact_path}  training_metrics={v.training_metrics}")
    registry.close()


def cmd_metrics(args: argparse.Namespace) -> None:
    service = _build_service(_default_data_dir())
    since = time.time() - args.window_seconds
    snapshot = service.compute_metrics(args.model_name, args.version, args.positive_label, since)
    if snapshot is None:
        print("no labeled predictions in window -- nothing to compute")
    else:
        print(
            f"n={snapshot.n_samples} precision={snapshot.precision:.3f} recall={snapshot.recall:.3f} "
            f"f1={snapshot.f1:.3f} roc_auc={snapshot.roc_auc} fpr={snapshot.false_positive_rate:.3f} "
            f"fnr={snapshot.false_negative_rate:.3f}"
        )
    service.close()


def cmd_drift(args: argparse.Namespace) -> None:
    service = _build_service(_default_data_dir())
    now = time.time()
    reports = service.check_all_drift(
        args.model_name, args.version,
        reference_since=now - args.reference_window_seconds - args.current_window_seconds,
        reference_until=now - args.current_window_seconds,
        current_since=now - args.current_window_seconds,
    )
    for r in reports:
        print(f"{r.drift_type.value}: score={r.score:.3f} threshold={r.threshold:.3f} is_drifting={r.is_drifting}")
    service.close()


def cmd_evaluate_retraining(args: argparse.Namespace) -> None:
    service = _build_service(_default_data_dir())
    decision = service.evaluate_retraining(args.model_name, args.version)
    print(f"triggered={decision.triggered}")
    for reason in decision.reasons:
        print(f"  - {reason}")
    service.close()


def cmd_serve(args: argparse.Namespace) -> None:
    """The long-running form of `metrics` + `drift` +
    `evaluate-retraining`, looped over every PRODUCTION version of every
    registered model on an interval -- what `docker-compose.yml`'s
    `model-monitor` service actually runs, so the container has a real
    job instead of a one-shot CLI invocation that would just exit
    immediately under `restart: unless-stopped`.
    """
    service = _build_service(_default_data_dir())
    if ensure_default_model_registered(service):
        logger.info("bootstrapped a default model -- Model Monitoring dashboard now has real data to show")
    stop = threading.Event()

    def _handle(signum, _frame) -> None:
        logger.info("received signal %d, shutting down", signum)
        stop.set()

    signal.signal(signal.SIGINT, _handle)
    signal.signal(signal.SIGTERM, _handle)

    logger.info("model-monitor serving loop started, interval=%.0fs", args.interval_seconds)
    while not stop.is_set():
        for model_name in service.registry.list_model_names():
            production = service.registry.get_production_version(model_name)
            if production is None:
                continue
            try:
                snapshot = service.compute_metrics(
                    model_name, production.version, args.positive_label, since=time.time() - args.window_seconds,
                )
                if snapshot is not None:
                    logger.info("%s v%d: f1=%.3f precision=%.3f recall=%.3f", model_name, production.version,
                                snapshot.f1, snapshot.precision, snapshot.recall)
                service.check_all_drift(
                    model_name, production.version,
                    reference_since=time.time() - args.reference_window_seconds - args.window_seconds,
                    reference_until=time.time() - args.window_seconds,
                    current_since=time.time() - args.window_seconds,
                )
                decision = service.evaluate_retraining(model_name, production.version)
                if decision.triggered:
                    logger.warning("retraining triggered for %s v%d: %s", model_name, production.version, decision.reasons)
            except Exception:
                logger.exception("monitoring cycle failed for %s -- continuing with the next model", model_name)
        stop.wait(timeout=args.interval_seconds)

    service.close()
    logger.info("model-monitor serving loop stopped")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="model_monitor.main")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("register", help="register a new model version (always starts in STAGING)")
    p.add_argument("--model-name", required=True)
    p.add_argument("--artifact-path", required=True)
    p.add_argument("--metrics", help="JSON dict of training-time metrics, e.g. '{\"f1\": 0.9}'")
    p.set_defaults(func=cmd_register)

    p = sub.add_parser("promote", help="promote a version to a deployment stage")
    p.add_argument("--model-name", required=True)
    p.add_argument("--version", type=int, required=True)
    p.add_argument("--stage", choices=[s.value for s in DeploymentStage], required=True)
    p.add_argument("--canary-pct", type=float, default=0.0)
    p.set_defaults(func=cmd_promote)

    p = sub.add_parser("list", help="list every registered version of a model")
    p.add_argument("--model-name", required=True)
    p.set_defaults(func=cmd_list)

    p = sub.add_parser("metrics", help="compute precision/recall/F1/ROC-AUC/FPR/FNR over a recent window")
    p.add_argument("--model-name", required=True)
    p.add_argument("--version", type=int, required=True)
    p.add_argument("--positive-label", required=True)
    p.add_argument("--window-seconds", type=float, default=86400.0)
    p.set_defaults(func=cmd_metrics)

    p = sub.add_parser("drift", help="run all three drift detectors")
    p.add_argument("--model-name", required=True)
    p.add_argument("--version", type=int, required=True)
    p.add_argument("--reference-window-seconds", type=float, default=86400.0)
    p.add_argument("--current-window-seconds", type=float, default=3600.0)
    p.set_defaults(func=cmd_drift)

    p = sub.add_parser("evaluate-retraining", help="check retraining trigger conditions")
    p.add_argument("--model-name", required=True)
    p.add_argument("--version", type=int, required=True)
    p.set_defaults(func=cmd_evaluate_retraining)

    p = sub.add_parser("serve", help="continuously monitor every registered model's PRODUCTION version")
    p.add_argument("--positive-label", default="malicious")
    p.add_argument("--window-seconds", type=float, default=3600.0)
    p.add_argument("--reference-window-seconds", type=float, default=86400.0)
    p.add_argument("--interval-seconds", type=float, default=300.0)
    p.set_defaults(func=cmd_serve)

    return parser


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    args = build_parser().parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
