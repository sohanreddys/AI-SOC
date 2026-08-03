"""Rotating JSONL output writer for detections.

Same single-threaded, no-queue design as the normalization engine's
`sink.py`, for the same reason: one producer (the read -> detect -> write
loop in `engine.py`), no fan-in to decouple. See that module's docstring
for the full reasoning — duplicated here rather than imported across the
service boundary, per the independent-deployability principle already
established across this pipeline.
"""

from __future__ import annotations

import gzip
import shutil
import time
from pathlib import Path

from .models import Detection


class RotatingJSONLWriter:
    def __init__(
        self,
        directory: str | Path,
        base_filename: str = "detections",
        max_bytes: int = 50 * 1024 * 1024,
        rotate_interval_seconds: int = 24 * 60 * 60,
        backup_count: int = 14,
    ):
        self.directory = Path(directory)
        self.directory.mkdir(parents=True, exist_ok=True)
        self.base_filename = base_filename
        self.max_bytes = max_bytes
        self.rotate_interval_seconds = rotate_interval_seconds
        self.backup_count = backup_count

        self._path = self.directory / f"{base_filename}.jsonl"
        self._fh = open(self._path, "a", buffering=1)
        self._opened_at = time.time()

    def write(self, detection: Detection) -> None:
        self._maybe_rotate()
        self._fh.write(detection.to_json())
        self._fh.write("\n")

    def flush(self) -> None:
        self._fh.flush()

    def close(self) -> None:
        self._fh.flush()
        self._fh.close()

    def _maybe_rotate(self) -> None:
        size_exceeded = self._path.exists() and self._path.stat().st_size >= self.max_bytes
        time_exceeded = (time.time() - self._opened_at) >= self.rotate_interval_seconds
        if size_exceeded or time_exceeded:
            self._rotate()

    def _rotate(self) -> None:
        self._fh.close()
        stamp = f"{time.strftime('%Y%m%dT%H%M%S', time.gmtime())}.{time.time_ns() % 1_000_000:06d}Z"
        rotated = self.directory / f"{self.base_filename}.{stamp}.jsonl"
        self._path.rename(rotated)
        self._compress(rotated)
        self._prune_old_backups()
        self._fh = open(self._path, "a", buffering=1)
        self._opened_at = time.time()

    def _compress(self, path: Path) -> None:
        gz_path = path.with_suffix(path.suffix + ".gz")
        with open(path, "rb") as src, gzip.open(gz_path, "wb") as dst:
            shutil.copyfileobj(src, dst)
        path.unlink()

    def _prune_old_backups(self) -> None:
        backups = sorted(
            self.directory.glob(f"{self.base_filename}.*.jsonl.gz"),
            key=lambda p: p.stat().st_mtime,
        )
        excess = len(backups) - self.backup_count
        for old in backups[: max(excess, 0)]:
            old.unlink(missing_ok=True)
