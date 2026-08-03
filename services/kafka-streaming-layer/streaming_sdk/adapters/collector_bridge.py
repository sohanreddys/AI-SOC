"""CollectorBridge -- the `Collectors -> Kafka` arrow, concretely.

Design decision — tail the collectors' existing local JSONL sink files,
don't modify `log-collection-engine` or `endpoint-telemetry-framework`
to speak Kafka directly: both already write a proven, tested,
crash-safe rotating JSONL stream (`RotatingJSONLWriter`) to
`raw/*.jsonl` on the shared logs volume. Tailing that file and
republishing each line to Kafka is the same non-invasive "wrap what
already works" approach `endpoint-telemetry-framework` itself used for
its 5 wrapped plugins — it decouples "can a collector reliably capture
telemetry" (already solved) from "can telemetry reliably reach Kafka"
(this module's only job), and means a collector process can keep running
completely unaware Kafka exists, the same way it's unaware whether
`log-normalization-engine` is watching its output today.

Design decision — `host_id` is the partition key, parsed straight out
of each line's own JSON, not derived from this bridge's own hostname:
one bridge instance could plausibly tail output aggregated from several
hosts (e.g. a fleet log-shipper scenario); keying on the event's own
`host_id` field (which every collector in this project already writes –
`NormalizedEvent`/`TelemetryEvent` both carry it) keeps
`topics.py`'s per-host ordering guarantee correct regardless of how many
hosts one bridge instance happens to be tailing.
"""

from __future__ import annotations

import json
import logging
import os
import time
from pathlib import Path
from typing import Callable

from ..config import KafkaSettings, load_settings
from ..models import new_event
from ..producer import IdempotentProducer
from ..topics import RAW_EVENTS

logger = logging.getLogger("streaming_sdk.adapters.collector_bridge")


class FileTailer:
    """Follows a JSONL file, surviving rotation -- same proven design
    reimplemented across this project (log-normalization-engine,
    endpoint-telemetry-framework's `file_tail.py`, etc.); kept here
    rather than cross-imported so this service stays independently
    deployable, matching the established per-service isolation
    convention (see `../../endpoint-telemetry-framework/FOLDER_STRUCTURE.md`
    for the same rationale stated there).
    """

    def __init__(self, path: str | Path, from_start: bool = False, poll_interval: float = 0.5):
        self.path = Path(path)
        self.poll_interval = poll_interval
        self._from_start = from_start
        self._fh = None
        self._ino: tuple[int, int] | None = None

    def _open(self) -> None:
        self._fh = open(self.path, "r")
        st = os.fstat(self._fh.fileno())
        self._ino = (st.st_dev, st.st_ino)
        if not self._from_start:
            self._fh.seek(0, os.SEEK_END)

    def _current_file_ino(self) -> tuple[int, int] | None:
        try:
            st = self.path.stat()
        except FileNotFoundError:
            return None
        return (st.st_dev, st.st_ino)

    def _reopen_if_rotated(self) -> None:
        current = self._current_file_ino()
        if current is None:
            return
        if current != self._ino:
            try:
                self._fh.close()
            except OSError:
                pass
            self._fh = open(self.path, "r")
            self._ino = current
            return
        pos = self._fh.tell()
        size = self.path.stat().st_size
        if size < pos:
            self._fh.seek(0)

    def lines(self, stop_check: Callable[[], bool]):
        while True:
            if self._fh is None:
                if not self.path.exists():
                    if stop_check():
                        return
                    time.sleep(self.poll_interval)
                    continue
                self._open()
            pos = self._fh.tell()
            line = self._fh.readline()
            if line and line.endswith("\n"):
                yield line[:-1]
                continue
            if line:
                self._fh.seek(pos)
            if stop_check():
                return
            self._reopen_if_rotated()
            time.sleep(self.poll_interval)


class CollectorBridge:
    def __init__(
        self,
        watch_paths: list[str | Path],
        settings: KafkaSettings | None = None,
        producer: IdempotentProducer | None = None,
        poll_interval: float = 0.5,
    ) -> None:
        self.watch_paths = [Path(p) for p in watch_paths]
        self.producer = producer or IdempotentProducer(settings or load_settings())
        self.poll_interval = poll_interval
        self.events_bridged = 0
        self.parse_errors = 0

    def run(self, should_stop: Callable[[], bool]) -> None:
        import threading

        threads = [
            threading.Thread(target=self._tail_one, args=(path, should_stop), daemon=True)
            for path in self.watch_paths
        ]
        for t in threads:
            t.start()
        try:
            while not should_stop():
                self.producer.poll_and_flush()
                time.sleep(0.5)
        finally:
            self.producer.flush()
            for t in threads:
                t.join(timeout=5)

    def _tail_one(self, path: Path, should_stop: Callable[[], bool]) -> None:
        tailer = FileTailer(path, from_start=False, poll_interval=self.poll_interval)
        logger.info("bridging %s -> %s", path, RAW_EVENTS.name)
        for raw_line in tailer.lines(should_stop):
            self._bridge_line(raw_line)

    def _bridge_line(self, raw_line: str) -> None:
        try:
            payload = json.loads(raw_line)
        except json.JSONDecodeError:
            self.parse_errors += 1
            logger.debug("skipping non-JSON line: %s", raw_line[:120])
            return

        host_id = payload.get("host_id") or "unknown"
        event = new_event(key=host_id, value=payload)
        self.producer.produce(RAW_EVENTS.name, event)
        self.events_bridged += 1
