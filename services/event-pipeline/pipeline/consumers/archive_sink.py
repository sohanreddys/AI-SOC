# The durable record: every event that reaches this consumer is eventually
# written to disk, so its bus subscription uses drop_policy="block" (set by
# the caller, see main.py) rather than drop_oldest — losing archive entries
# under load would defeat the point of having a durable sink at all.
#
# Writes are batched (flush every `flush_batch` events or `flush_interval`
# seconds, whichever comes first) instead of one write() per event, trading
# a small, bounded durability window (at most `flush_interval` seconds of
# events lost on a hard crash) for far fewer syscalls under sustained load —
# the standard write-behind tradeoff. The in-memory buffer is a plain list
# capped at `flush_batch`, so memory use here is O(flush_batch), not O(all
# events ever seen).

from __future__ import annotations

import asyncio
import json
import logging
from pathlib import Path

from ..models import Event
from .base import BaseConsumer

logger = logging.getLogger(__name__)


class ArchiveSink(BaseConsumer):
    queue_maxsize = 20000
    drop_policy = "block"

    def __init__(self, path: Path, flush_batch: int = 50, flush_interval_seconds: float = 2.0) -> None:
        self.name = "archive-sink"
        self._path = path
        self._flush_batch = flush_batch
        self._flush_interval = flush_interval_seconds
        self._buffer: list[str] = []

    async def run(self, queue: "asyncio.Queue[Event]") -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        try:
            while True:
                try:
                    event = await asyncio.wait_for(queue.get(), timeout=self._flush_interval)
                    self._buffer.append(json.dumps(event.to_ws_message()))
                    if len(self._buffer) >= self._flush_batch:
                        await self._flush()
                except asyncio.TimeoutError:
                    await self._flush()
        finally:
            await self._flush()

    async def _flush(self) -> None:
        if not self._buffer:
            return
        # Do NOT clear self._buffer before the write is confirmed. The
        # previous version swapped it out first ("batch, self._buffer =
        # self._buffer, []") — if _write_batch then raised (disk full, a
        # permission error, a transient I/O error), those events were
        # already gone from the buffer and were never retried, silently
        # losing up to flush_batch events on the one consumer this
        # project's own module docstring says exists specifically so
        # "losing archive entries under load would defeat the point of
        # having a durable sink at all." See
        # docs/ENTERPRISE_SECURITY_REVIEW.md §5.
        batch = self._buffer
        await asyncio.to_thread(self._write_batch, batch)
        # Only remove the entries that were actually written -- if more
        # were appended to self._buffer while this flush's to_thread call
        # was in flight (run()'s queue.get() loop keeps appending
        # concurrently), a naive `self._buffer = []` here would silently
        # drop those newer entries too.
        del self._buffer[: len(batch)]

    def _write_batch(self, batch: list[str]) -> None:
        with open(self._path, "a") as fh:
            for line in batch:
                fh.write(line)
                fh.write("\n")
