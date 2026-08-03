"""Shared helper for plugins that tail a long-running subprocess
(`log stream`, the future `esf_helper`, a Wazuh agent's own CLI).

Four things every subprocess-tailing plugin needs done correctly:

1. Line-buffered, text-mode stdout iteration.
2. A background thread draining stderr — not optional: if stderr fills
   its OS pipe buffer while nothing reads it, the child blocks on
   write() and the whole plugin silently wedges. This exact bug was
   present in this framework's own first draft of esf_client.py's
   RealESFBackend (constructed the Popen with stderr=PIPE and never
   drained it) before being caught and fixed here.
3. Clean shutdown: terminate, wait briefly, kill if it didn't exit.
4. Shutdown that's actually *responsive even with no output* — a real
   bug caught by live testing, not a hypothetical: this module's first
   draft (ported faithfully from log-collection-engine's own version)
   read stdout via a plain `for line in proc.stdout:` on the calling
   thread, checking `should_stop()` only *between* lines. A subprocess
   that produces no output for a while (a real, common case — e.g. a
   `log stream` predicate that matches nothing for several seconds) left
   that thread blocked inside the OS-level readline() call with no way
   to notice a stop request until the *next* line finally arrived,
   sometimes indefinitely. Fixed by moving the blocking read onto its
   own background thread that feeds a bounded queue, with the caller-
   facing generator polling that queue on a short timeout — the same
   blocking-I/O-bridged-via-a-queue pattern this project already uses
   for `PolyfillESFBackend` and (in the sibling `event-pipeline` service)
   `FileWatchProducer`, applied here for the same reason: stop() must be
   responsive regardless of what the underlying blocking primitive is
   doing.
"""

from __future__ import annotations

import logging
import queue
import subprocess
import threading
from typing import Iterator

_SENTINEL = object()


def _drain_stderr(proc: subprocess.Popen, logger: logging.Logger) -> None:
    if proc.stderr is None:
        return
    for line in proc.stderr:
        line = line.strip()
        if line:
            logger.debug("stderr: %s", line)


def _read_stdout_into_queue(proc: subprocess.Popen, out_queue: "queue.Queue[object]") -> None:
    assert proc.stdout is not None
    try:
        for line in proc.stdout:
            out_queue.put(line)
    finally:
        out_queue.put(_SENTINEL)  # signals real EOF/process exit, not a stop request


def stream_subprocess_lines(
    cmd: list[str],
    should_stop,
    logger: logging.Logger,
    poll_timeout: float = 0.5,
) -> Iterator[str]:
    """`should_stop` is a zero-arg callable (`Callable[[], bool]`), not a
    threading.Event, matching CollectorPlugin.should_stop's shape — a
    plugin can pass `lambda: self.should_stop` directly.
    """
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1)
    stderr_thread = threading.Thread(target=_drain_stderr, args=(proc, logger), daemon=True)
    stderr_thread.start()

    out_queue: "queue.Queue[object]" = queue.Queue()
    reader_thread = threading.Thread(target=_read_stdout_into_queue, args=(proc, out_queue), daemon=True)
    reader_thread.start()

    exited_cleanly = False
    try:
        while True:
            if should_stop():
                exited_cleanly = True
                break
            try:
                item = out_queue.get(timeout=poll_timeout)
            except queue.Empty:
                continue  # no line yet -- loop back around to re-check should_stop()
            if item is _SENTINEL:
                break  # the subprocess itself exited -- not a stop request
            line = item.strip()
            if line:
                yield line
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)

    if not exited_cleanly and proc.returncode not in (0, -15):
        raise RuntimeError(f"subprocess {cmd[0]!r} exited unexpectedly with code {proc.returncode}")
