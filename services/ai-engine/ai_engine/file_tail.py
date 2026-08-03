"""Follows a rotating JSONL file, same tailer used by every prior stage.

This is the **fourth** copy of this exact utility in the AI-SOC monorepo
(collection engine, normalization engine, detection engine, now this one).
The "rule of three" invoked to justify the third copy (see the detection
engine's own `file_tail.py`) has now genuinely been crossed — four
independent services duplicating the same ~70 lines is the point where
extracting it into the `libs/shared-schemas/` package the Phase 0
architecture already reserved for this stops being premature and starts
being overdue. Flagged here explicitly as deferred debt rather than done
: refactoring four already-tested services' shared dependency at the tail
end of building a fifth is exactly the kind of change that should happen
as its own reviewed, isolated follow-up — not folded silently into this
phase's diff.
"""

from __future__ import annotations

import os
import time
from pathlib import Path
from typing import Iterator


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

    def lines(self, stop_check) -> Iterator[str]:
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
