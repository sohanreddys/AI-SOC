# Three subcommands mirroring the two real phases of building a dataset:
# `collect` (run the live campaign, produce ground-truth windows),
# `build` (normalize what was collected, then label/featurize/embed/
# split/export), and `run` (both, in sequence — the "complete pipeline").
# Split so a long collection campaign and the fast, repeatable build step
# don't have to happen together every time — you can re-run `build` with
# different split ratios or a different embedding model against the same
# collected data without recollecting.

from __future__ import annotations

import argparse
import json
import logging
import subprocess
import sys

from .collection import CollectionOrchestrator, load_windows
from .config import DatasetPipelineConfig, load_config
from .pipeline import DatasetPipeline, load_normalized_events

logger = logging.getLogger(__name__)


def _run_normalization(config: DatasetPipelineConfig) -> None:
    venv_python = config.normalization_engine_dir / ".venv" / "bin" / "python"
    python_bin = str(venv_python) if venv_python.exists() else sys.executable
    logger.info("running log-normalization-engine once over collected raw events")
    subprocess.run(
        [python_bin, "main.py", "--mode", "once"],
        cwd=str(config.normalization_engine_dir),
        check=True,
    )


def cmd_collect(config: DatasetPipelineConfig) -> None:
    orchestrator = CollectionOrchestrator(config)
    windows = orchestrator.run_campaign()
    orchestrator.save_windows(windows)
    print(f"collected {len(windows)} windows -> {config.windows_path}")


def cmd_build(config: DatasetPipelineConfig) -> None:
    _run_normalization(config)
    windows = load_windows(config.windows_path)
    normalized_path = config.logs_dir / "normalized" / "normalized_events.jsonl"
    events = load_normalized_events(normalized_path)
    logger.info("loaded %d normalized events and %d windows", len(events), len(windows))

    pipeline = DatasetPipeline(config)
    summary = pipeline.build(events, windows)
    print(json.dumps(summary, indent=2))


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    parser = argparse.ArgumentParser(prog="dataset-pipeline")
    subparsers = parser.add_subparsers(dest="cmd", required=True)
    subparsers.add_parser("collect", help="run a live collection campaign (normal baseline + every attack simulation)")
    subparsers.add_parser("build", help="normalize, label, featurize, embed, split, and export a dataset")
    subparsers.add_parser("run", help="collect then build in one shot")
    args = parser.parse_args()

    config = load_config()
    if args.cmd == "collect":
        cmd_collect(config)
    elif args.cmd == "build":
        cmd_build(config)
    elif args.cmd == "run":
        cmd_collect(config)
        cmd_build(config)


if __name__ == "__main__":
    main()
