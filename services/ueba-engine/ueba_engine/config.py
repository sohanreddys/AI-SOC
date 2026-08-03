"""DB path convention -- matches `detection-engineering-platform/config.py`:
an env var override, else a `data/` directory at the service root (relative
to this package file, not the process's cwd, so it doesn't depend on where
`main.py` happens to be launched from)."""

from __future__ import annotations

import os
from pathlib import Path


def default_db_path() -> Path:
    override = os.environ.get("AISOC_UEBA_ENGINE_DB")
    if override:
        return Path(override)
    return Path(__file__).resolve().parents[1] / "data" / "ueba.db"
