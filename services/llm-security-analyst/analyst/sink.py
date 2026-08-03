"""Rotating JSONL output writer — same size/time rotation policy as every
other stage of this pipeline, sized for this service's heterogeneous
findings (ten different capability output shapes as plain dicts), the same
reasoning as the AI engine's `RotatingJSONLSink` in Phase 5. This is a batch
report generator, not a 24/7 tailer (see `main.py`'s docstring on why this
service has no follow mode), so unlike every prior phase's sink this one
needs no thread lock — one process, one write loop, no concurrent writers.
"""

from __future__ import annotations

import gzip
import json
import shutil
import time
from pathlib import Path
from typing import Any


class RotatingJSONLWriter:
    def __init__(self, directory: str | Path, base_filename: str = "analyst_reports", max_bytes: int = 50 * 1024 * 1024):
        self.directory = Path(directory)
        self.directory.mkdir(parents=True, exist_ok=True)
        self.base_filename = base_filename
        self.max_bytes = max_bytes
        self._path = self.directory / f"{base_filename}.jsonl"
        self._fh = open(self._path, "a", buffering=1)

    def write(self, record: dict[str, Any]) -> None:
        if self._path.exists() and self._path.stat().st_size >= self.max_bytes:
            self._rotate()
        self._fh.write(json.dumps(record, default=str, separators=(",", ":")))
        self._fh.write("\n")

    def _rotate(self) -> None:
        self._fh.close()
        stamp = f"{time.strftime('%Y%m%dT%H%M%S', time.gmtime())}.{time.time_ns() % 1_000_000:06d}Z"
        rotated = self.directory / f"{self.base_filename}.{stamp}.jsonl"
        self._path.rename(rotated)
        gz_path = rotated.with_suffix(rotated.suffix + ".gz")
        with open(rotated, "rb") as src, gzip.open(gz_path, "wb") as dst:
            shutil.copyfileobj(src, dst)
        rotated.unlink()
        self._fh = open(self._path, "a", buffering=1)

    def close(self) -> None:
        self._fh.close()
