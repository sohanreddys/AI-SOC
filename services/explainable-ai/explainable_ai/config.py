"""Env-driven settings -- same convention every service in this project
follows (see `storage-layer/storage/config.py`, `feature-store/
feature_store/config.py`)."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


def _repo_root() -> Path:
    parents = Path(__file__).resolve().parents
    return parents[3] if len(parents) > 3 else Path.cwd()


@dataclass(frozen=True)
class Settings:
    logs_dir: Path
    models_dir: Path
    feature_store_db: Path
    llm_model: str


def load_settings() -> Settings:
    logs_dir = Path(os.environ.get("AISOC_LOGS_DIR") or (_repo_root() / "logs"))
    models_dir = Path(os.environ.get("AISOC_MODELS_DIR") or (_repo_root() / "models"))
    feature_store_db = Path(
        os.environ.get("AISOC_FEATURE_STORE_SQLITE_PATH")
        or (_repo_root() / "data" / "feature_store" / "features.db")
    )
    return Settings(
        logs_dir=logs_dir,
        models_dir=models_dir,
        feature_store_db=feature_store_db,
        llm_model=os.environ.get("AISOC_EXPLAIN_LLM_MODEL", "claude-opus-4-8"),
    )
