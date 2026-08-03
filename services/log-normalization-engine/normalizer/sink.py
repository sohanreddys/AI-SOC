"""Rotating JSONL output writer for normalized events.

Design decision — no queue/writer-thread split here, unlike the collection
engine's `sink.py`: that split existed in Phase 2 to solve a fan-in problem
— eight collector threads writing concurrently need decoupling from a
single slow disk writer. This engine has exactly one producer (the
single-threaded read -> normalize -> write loop in `engine.py`), so there is
no concurrency to decouple. Adding a queue here would be complexity solving
a problem this component doesn't have. If a future version parallelizes
normalization across worker threads, this is exactly the seam where a queue
would go back in — noted, not built ahead of the need.

Rotation policy (size- or time-based, whichever first; gzip + prune old
backups) is identical in spirit to the collection engine's, because "don't
fill the disk on a 24/7 service" is the same requirement here as there —
duplicated intentionally per the service-independence reasoning already
documented in the collection engine's README, not re-imported across the
service boundary.
"""

from __future__ import annotations

import gzip
import shutil
import time
from pathlib import Path

from .models import UnifiedEvent


class RotatingJSONLWriter:
    def __init__(
        self,
        directory: str | Path,
        base_filename: str = "normalized_events",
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

    def write(self, event: UnifiedEvent) -> None:
        self._maybe_rotate()
        self._fh.write(event.to_json())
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
