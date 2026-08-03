"""Where TelemetryEvents end up — same proven design as
log-collection-engine/engine/sink.py (bounded queue, drop-oldest under
pressure, size-and-time rotation, gzip, pruned backups), reimplemented
here for TelemetryEvent rather than cross-imported (see
FOLDER_STRUCTURE.md on why services stay self-contained).

Output lands in the exact same `raw/` directory log-collection-engine
already writes to (see config/plugins.yaml's default `output_dir`) —
log-normalization-engine's file tailer doesn't care which process wrote
a given line, only that it's valid JSON with a recognized `source`.
"""

from __future__ import annotations

import gzip
import logging
import os
import queue
import shutil
import threading
import time
from pathlib import Path

from .models import TelemetryEvent

logger = logging.getLogger("etf.sink")


class RotatingJSONLWriter:
    """Pure file-rotation logic, kept separate from queueing so it's
    unit-testable without threads: construct one, call `write_line()` in
    a loop, assert on disk."""

    def __init__(
        self,
        directory: str | Path,
        base_filename: str = "etf_events",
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

    def write_line(self, line: str) -> None:
        self._maybe_rotate()
        self._fh.write(line)
        self._fh.write("\n")

    def flush(self) -> None:
        self._fh.flush()
        os.fsync(self._fh.fileno())

    def close(self) -> None:
        self._fh.close()

    def _maybe_rotate(self) -> None:
        size_exceeded = self._path.exists() and self._path.stat().st_size >= self.max_bytes
        time_exceeded = (time.time() - self._opened_at) >= self.rotate_interval_seconds
        if size_exceeded or time_exceeded:
            self._rotate()

    def _rotate(self) -> None:
        self._fh.close()
        # Microsecond resolution -- sustained high event volume can
        # trigger several rotations within the same second; second-
        # resolution names would collide and POSIX rename() silently
        # overwrites on collision, quietly losing a whole rotated backup.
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
        for old in backups[:max(excess, 0)]:
            old.unlink(missing_ok=True)


class TelemetrySink:
    """Thread-safe: `write()` is called from N plugin threads (via
    PluginManager's dedup->sink handoff), a single background thread
    drains the queue and owns the RotatingJSONLWriter."""

    def __init__(
        self,
        directory: str | Path,
        base_filename: str = "etf_events",
        max_queue_size: int = 10_000,
        flush_every_n: int = 50,
        flush_interval_seconds: float = 2.0,
        console_mirror: bool = False,
        **rotation_kwargs,
    ):
        self._writer = RotatingJSONLWriter(directory, base_filename, **rotation_kwargs)
        self._queue: queue.Queue[TelemetryEvent] = queue.Queue(maxsize=max_queue_size)
        self._flush_every_n = flush_every_n
        self._flush_interval_seconds = flush_interval_seconds
        self._console_mirror = console_mirror
        self.dropped_count = 0
        self.written_count = 0
        self._stop_event = threading.Event()
        self._thread = threading.Thread(target=self._drain_loop, name="etf-sink-writer", daemon=True)
        self._thread.start()

    def write(self, event: TelemetryEvent) -> None:
        try:
            self._queue.put_nowait(event)
        except queue.Full:
            # Drop the *oldest* queued item, favoring fresh security
            # signal over stale -- same tradeoff log-collection-engine's
            # sink makes, documented there and carried over here.
            try:
                self._queue.get_nowait()
            except queue.Empty:
                pass
            self.dropped_count += 1
            try:
                self._queue.put_nowait(event)
            except queue.Full:
                pass

    def _drain_loop(self) -> None:
        unflushed = 0
        last_flush = time.time()
        while not self._stop_event.is_set() or not self._queue.empty():
            try:
                event = self._queue.get(timeout=0.5)
            except queue.Empty:
                if unflushed and (time.time() - last_flush) >= self._flush_interval_seconds:
                    self._writer.flush()
                    unflushed = 0
                    last_flush = time.time()
                continue
            try:
                line = event.to_json()
                self._writer.write_line(line)
                if self._console_mirror:
                    print(line, flush=True)
                self.written_count += 1
                unflushed += 1
            except OSError:
                logger.exception("failed writing event to disk")
            if unflushed >= self._flush_every_n:
                self._writer.flush()
                unflushed = 0
                last_flush = time.time()
        self._writer.flush()

    def close(self) -> None:
        self._stop_event.set()
        self._thread.join(timeout=10)
        self._writer.close()

    def health(self) -> dict[str, int]:
        return {
            "written_count": self.written_count,
            "dropped_count": self.dropped_count,
            "queue_depth": self._queue.qsize(),
        }
