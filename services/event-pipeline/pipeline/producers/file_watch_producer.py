# Event-driven ingestion, not polling: `watchfiles.awatch` blocks on the
# OS's native filesystem-change notification (FSEvents on macOS, inotify on
# Linux) via a background watcher thread, and only wakes this coroutine when
# the target file actually changes. There is no `while True: sleep(N); check
# size` loop anywhere in this class — the wakeup source is the OS, not a
# timer. This is the same rotation-safe tailing approach used by every prior
# phase's FileTailer (see log-normalization-engine/normalizer/file_tail.py),
# just triggered by fs events instead of a poll interval.
#
# By default (`from_start=False`) a producer starts at end-of-file, matching
# every earlier phase's tailer convention: a pipeline restart should not
# replay a service's entire history back through the bus.

from __future__ import annotations

import asyncio
import json
import logging
import os
from pathlib import Path
from typing import TextIO

import watchfiles

from ..bus import EventBus
from ..config import SourceSpec
from ..models import Event
from .base import BaseProducer

logger = logging.getLogger(__name__)


class FileWatchProducer(BaseProducer):
    def __init__(self, spec: SourceSpec, from_start: bool = False) -> None:
        self.name = spec.name
        self._path = spec.path
        self._from_start = from_start
        self._fh: TextIO | None = None
        self._ino: tuple[int, int] | None = None

    async def run(self, bus: EventBus) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        await asyncio.to_thread(self._ensure_open)
        # Catch anything written between init and the first watch wakeup.
        await self._drain(bus)

        stop_event = asyncio.Event()
        try:
            async for changes in watchfiles.awatch(self._path.parent, stop_event=stop_event):
                if any(Path(changed_path) == self._path for _, changed_path in changes):
                    await self._drain(bus)
        except asyncio.CancelledError:
            stop_event.set()
            raise

    async def _drain(self, bus: EventBus) -> None:
        lines = await asyncio.to_thread(self._read_new_lines)
        for line in lines:
            line = line.strip()
            if not line:
                continue
            try:
                raw = json.loads(line)
            except json.JSONDecodeError:
                logger.warning("%s: skipping malformed JSON line", self.name)
                continue
            await bus.publish(Event.from_raw(self.name, self.name, raw))

    # -- sync helpers, run off the event loop via asyncio.to_thread --

    def _ensure_open(self) -> None:
        if not self._path.exists():
            return
        # Close any handle already open before overwriting self._fh --
        # this method runs once at the start of every run() invocation,
        # and run() is exactly what the Supervisor calls again after
        # every crash/exception (with exponential backoff). Without this,
        # a producer that crash-loops leaks one file descriptor per
        # restart, eventually exhausting the process's FD limit and
        # crashing the whole pipeline with "Too many open files" -- the
        # opposite of the reliability the Supervisor exists to provide.
        # _reopen_if_rotated() a few lines below already did this
        # correctly; this method just hadn't matched it. See
        # docs/ENTERPRISE_SECURITY_REVIEW.md §4.
        if self._fh is not None:
            try:
                self._fh.close()
            except OSError:
                pass
        self._fh = open(self._path, "r")
        st = os.fstat(self._fh.fileno())
        self._ino = (st.st_dev, st.st_ino)
        if not self._from_start:
            self._fh.seek(0, os.SEEK_END)

    def _current_ino(self) -> tuple[int, int] | None:
        try:
            st = self._path.stat()
        except FileNotFoundError:
            return None
        return (st.st_dev, st.st_ino)

    def _reopen_if_rotated(self) -> None:
        current = self._current_ino()
        if current is None:
            return
        if self._fh is None or current != self._ino:
            if self._fh is not None:
                try:
                    self._fh.close()
                except OSError:
                    pass
            self._fh = open(self._path, "r")
            self._ino = current
            return
        pos = self._fh.tell()
        size = self._path.stat().st_size
        if size < pos:
            self._fh.seek(0)

    def _read_new_lines(self) -> list[str]:
        self._reopen_if_rotated()
        if self._fh is None:
            return []
        lines: list[str] = []
        while True:
            pos = self._fh.tell()
            line = self._fh.readline()
            if line and line.endswith("\n"):
                lines.append(line)
                continue
            if line:
                # Partial line at EOF — rewind, wait for the rest to arrive.
                self._fh.seek(pos)
            break
        return lines
