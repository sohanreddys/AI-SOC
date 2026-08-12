"""Follows a rotating JSONL file, same tailer used by every prior stage.

This is the **sixth** copy of this exact utility in the AI-SOC monorepo
(collection engine, normalization engine, detection engine, AI engine,
UEBA engine, now this one). `ueba-engine/ueba_engine/file_tail.py`'s
own docstring already flagged five copies as having crossed the point
where extracting this into `libs/shared-schemas/` stops being
premature -- this sixth copy doesn't change that judgment, it just
repeats the same deferred-debt tradeoff for the same reason:
refactoring six already-tested services' shared dependency at the tail
end of building a seventh service is its own reviewed, isolated
follow-up, not something to fold silently into this phase's diff.
"""

from __future__ import annotations

import os
import threading
from pathlib import Path
from typing import Callable, Iterator


class FileTailer:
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

    def lines(self, stop_event: threading.Event, on_poll: Callable[[], None] | None = None) -> Iterator[str]:
        # on_poll (soar-engine File 10): called once per outer-loop
        # iteration, whether or not a line was found -- this is the
        # actual "the tail loop is alive and iterating" signal a caller
        # needs for liveness/heartbeat purposes. Placed before every
        # other branch (including the file-doesn't-exist-yet wait) so it
        # fires at a steady ~poll_interval cadence in every state, not
        # only once a line has ever been read.
        #
        # stop_event.wait(poll_interval) (soar-engine File 10, replacing
        # a plain time.sleep(poll_interval)): a bare sleep can't be woken
        # early by the caller setting the event, so a shutdown request
        # arriving right after a wait started here) waited out the full
        # poll_interval before ever being noticed -- harmless as long as
        # nobody was watching, but worker.py's stop() now joins this
        # thread before returning (needed so the caller can safely close
        # the shared SOARStore connection right after stop() -- see that
        # method's own docstring), so every uninterruptible sleep here
        # became real, directly-felt shutdown latency. Event.wait()
        # returns as soon as the event is set, not after the timeout.
        while True:
            if on_poll is not None:
                on_poll()
            if self._fh is None:
                if not self.path.exists():
                    if stop_event.wait(self.poll_interval):
                        return
                    continue
                self._open()
            pos = self._fh.tell()
            line = self._fh.readline()
            if line and line.endswith("\n"):
                yield line[:-1]
                continue
            if line:
                self._fh.seek(pos)
            if stop_event.is_set():
                return
            self._reopen_if_rotated()
            if stop_event.wait(self.poll_interval):
                return
