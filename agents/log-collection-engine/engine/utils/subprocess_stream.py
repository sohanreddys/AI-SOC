"""Shared helper for collectors that tail a long-running subprocess
(`log stream`, `tshark`). Both need the exact same three things done
correctly, so this is written once instead of copy-pasted twice:

1. Line-buffered, text-mode stdout iteration — so events are yielded as
   they arrive, not batched by the OS pipe buffer.
2. A background thread draining stderr. This one is not optional: if stderr
   fills its pipe buffer while nothing is reading it, the child process
   blocks on write() and the whole collector silently wedges. This is a
   classic `subprocess` footgun and the reason it's centralized here rather
   than trusted to every collector author to remember.
3. Clean shutdown — on `stop_event`, terminate the child, wait briefly, then
   kill if it didn't exit. A collector thread that leaks a `log stream`
   child process every restart will eventually starve the machine of file
   descriptors.
"""

from __future__ import annotations

import logging
import subprocess
import threading
import time
from typing import Iterator


def _drain_stderr(proc: subprocess.Popen, logger: logging.Logger) -> None:
    if proc.stderr is None:
        return
    for line in proc.stderr:
        line = line.strip()
        if line:
            logger.debug("stderr: %s", line)


def stream_subprocess_lines(
    cmd: list[str],
    stop_event: threading.Event,
    logger: logging.Logger,
) -> Iterator[str]:
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        bufsize=1,
    )
    stderr_thread = threading.Thread(target=_drain_stderr, args=(proc, logger), daemon=True)
    stderr_thread.start()

    try:
        assert proc.stdout is not None
        for line in proc.stdout:
            if stop_event.is_set():
                break
            line = line.strip()
            if line:
                yield line
        exited_cleanly = stop_event.is_set()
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
