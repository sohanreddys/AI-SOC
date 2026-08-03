from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


def _repo_root() -> Path:
    # Safe against shallower layouts than a full repo checkout -- falls
    # back to cwd instead of raising IndexError if .parents[3] doesn't
    # exist (found by the same bug crashing several sibling services when
    # containerized; fixed here too even though this one isn't
    # containerized in this pass, since it's the same latent bug).
    parents = Path(__file__).resolve().parents
    return parents[3] if len(parents) > 3 else Path.cwd()


@dataclass(frozen=True, slots=True)
class DatasetPipelineConfig:
    logs_dir: Path
    output_dir: Path
    attack_simulator_dir: Path
    collection_engine_dir: Path
    normalization_engine_dir: Path
    windows_path: Path
    normal_window_seconds: float = 90.0
    embedding_model: str = "sentence-transformers/all-MiniLM-L6-v2"
    train_ratio: float = 0.7
    val_ratio: float = 0.15
    test_ratio: float = 0.15
    random_seed: int = 42


def load_config() -> DatasetPipelineConfig:
    root = _repo_root()
    logs_dir = Path(os.environ.get("AISOC_LOGS_DIR", root / "logs")).expanduser()
    output_dir = Path(os.environ.get("AISOC_DATASET_OUTPUT_DIR", root / "datasets")).expanduser()
    return DatasetPipelineConfig(
        logs_dir=logs_dir,
        output_dir=output_dir,
        attack_simulator_dir=root / "services" / "attack-simulator",
        collection_engine_dir=root / "agents" / "log-collection-engine",
        normalization_engine_dir=root / "services" / "log-normalization-engine",
        windows_path=output_dir / "windows.jsonl",
        normal_window_seconds=float(os.environ.get("AISOC_DATASET_NORMAL_SECONDS", "90")),
    )
