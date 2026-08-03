"""Real subprocess tests -- no mocking of subprocess.Popen anywhere,
matching this project's established standard of testing I/O boundaries
against the real thing.
"""

from __future__ import annotations

import logging
import threading
import time

import pytest

from etf.utils.subprocess_stream import stream_subprocess_lines

logger = logging.getLogger("test")


def test_yields_real_lines_from_a_real_subprocess():
    lines = list(stream_subprocess_lines(
        ["/bin/echo", "-e", "line1\\nline2\\nline3"], should_stop=lambda: False, logger=logger,
    ))
    # /bin/echo -e behavior differs slightly across shells/macOS versions;
    # assert on the substantive content rather than exact formatting.
    joined = "\n".join(lines)
    assert "line1" in joined


def test_stops_promptly_even_when_the_subprocess_produces_no_output():
    # Regression guard for a real bug caught by live testing: the first
    # draft of this module blocked on `for line in proc.stdout:` on the
    # calling thread, only checking should_stop() *between* lines -- a
    # subprocess with no output for a while left it stuck with no way to
    # notice a stop request. `sleep 30` produces zero stdout output,
    # which is exactly the pathological case that exposed it.
    should_stop = threading.Event()
    results = []

    def consume():
        for line in stream_subprocess_lines(["/bin/sleep", "30"], should_stop=should_stop.is_set, logger=logger):
            results.append(line)

    thread = threading.Thread(target=consume, daemon=True)
    start = time.monotonic()
    thread.start()
    time.sleep(0.3)  # let it actually launch and block waiting for (nonexistent) output
    should_stop.set()
    thread.join(timeout=3)
    elapsed = time.monotonic() - start

    assert not thread.is_alive(), "stream_subprocess_lines did not stop promptly with a silent subprocess"
    assert elapsed < 3.0
    assert results == []


def test_raises_on_unexpected_nonzero_exit():
    with pytest.raises(RuntimeError, match="exited unexpectedly"):
        list(stream_subprocess_lines(["/bin/sh", "-c", "exit 7"], should_stop=lambda: False, logger=logger))


def test_clean_exit_code_zero_does_not_raise():
    # A subprocess that produces no output and exits 0 on its own (not
    # via a stop request) must not be treated as an error.
    lines = list(stream_subprocess_lines(["/bin/sh", "-c", "exit 0"], should_stop=lambda: False, logger=logger))
    assert lines == []


def test_stderr_does_not_block_stdout_delivery():
    # A real, if small, stderr write -- confirms the stderr-drain thread
    # is actually running and not blocking anything.
    lines = list(stream_subprocess_lines(
        ["/bin/sh", "-c", "echo to_stdout; echo to_stderr >&2"],
        should_stop=lambda: False, logger=logger,
    ))
    assert "to_stdout" in lines
