"""Env-driven settings -- same convention every service in this project
follows (see `feature-store/feature_store/config.py`, `explainable-ai/
explainable_ai/config.py`)."""

from __future__ import annotations

import os
from pathlib import Path


def default_db_path() -> Path:
    configured = os.environ.get("AISOC_DETECTION_PLATFORM_DB")
    if configured:
        return Path(configured)
    return Path(__file__).resolve().parents[1] / "data" / "rules.db"
