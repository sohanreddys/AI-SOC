"""`tail -F`-equivalent for Python: follow a file by content, survive rotation.

Zeek rotates conn.log/dns.log/http.log/ssl.log on its own schedule (hourly by
default under zeekctl). A naive "keep the file handle open forever" tailer
would silently stop receiving new lines the moment Zeek rotates, because the
old file handle now points at an unlinked inode that nothing is writing to
anymore.

Design decision — detect rotation by comparing `(st_dev, st_ino)` of the path
against what our open handle points to, checked only when a `readline()`
comes back empty (i.e. we're caught up and would otherwise just be polling
uselessly). This is the same detection strategy `tail -F` uses. A truncated
file (same inode, smaller size — some log writers truncate-and-rewrite
instead of rename-and-recreate) is handled the same way: seek back to 0.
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
            return  # file momentarily missing mid-rotation; try again next poll
        if current != self._ino:
            try:
                self._fh.close()
            except OSError:
                pass
            self._fh = open(self.path, "r")
            self._ino = current
            return
        # Same inode but the file shrank underneath us: writer truncated in place.
        pos = self._fh.tell()
        size = self.path.stat().st_size
        if size < pos:
            self._fh.seek(0)

    def lines(self, stop_check) -> Iterator[str]:
        """`stop_check` is a zero-arg callable returning True when we should stop —
        kept as a callable rather than a threading.Event so this class has no
        dependency on how the caller manages shutdown.
        """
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
                # Partial line — the writer hasn't flushed the trailing "\n" yet.
                # Rewind so the next poll re-reads it whole instead of losing
                # this prefix, which would otherwise silently corrupt the line.
                self._fh.seek(pos)
            if stop_check():
                return
            self._reopen_if_rotated()
            time.sleep(self.poll_interval)
