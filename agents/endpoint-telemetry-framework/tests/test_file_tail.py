from __future__ import annotations

import threading
import time

from etf.utils.file_tail import FileTailer


def _collect(tailer: FileTailer, stop_event: threading.Event) -> list[str]:
    return list(tailer.lines(stop_event.is_set))


def test_from_start_true_reads_existing_content(tmp_path):
    path = tmp_path / "log.jsonl"
    path.write_text("line1\nline2\n")

    tailer = FileTailer(path, from_start=True, poll_interval=0.05)
    stop_event = threading.Event()
    lines: list[str] = []

    def run():
        for line in tailer.lines(stop_event.is_set):
            lines.append(line)

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    time.sleep(0.3)
    stop_event.set()
    thread.join(timeout=2)

    assert lines == ["line1", "line2"]


def test_from_start_false_only_sees_new_lines(tmp_path):
    path = tmp_path / "log.jsonl"
    path.write_text("old_line\n")

    tailer = FileTailer(path, from_start=False, poll_interval=0.05)
    stop_event = threading.Event()
    lines: list[str] = []

    def run():
        for line in tailer.lines(stop_event.is_set):
            lines.append(line)

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    time.sleep(0.2)  # let it establish its from-end position

    with open(path, "a") as fh:
        fh.write("new_line\n")

    deadline = time.time() + 2
    while not lines and time.time() < deadline:
        time.sleep(0.05)

    stop_event.set()
    thread.join(timeout=2)

    assert lines == ["new_line"]


def test_survives_rotation_without_losing_lines(tmp_path):
    # Real rotation, not a mock -- rename the file out from under the
    # tailer (matches RotatingJSONLWriter's own real rotation behavior in
    # sink.py) and confirm it reopens the new file at the same path
    # rather than continuing to read the renamed-away one.
    path = tmp_path / "log.jsonl"
    path.write_text("")

    tailer = FileTailer(path, from_start=False, poll_interval=0.05)
    stop_event = threading.Event()
    lines: list[str] = []

    def run():
        for line in tailer.lines(stop_event.is_set):
            lines.append(line)

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    time.sleep(0.2)

    with open(path, "a") as fh:
        fh.write("before_rotation\n")
    time.sleep(0.2)

    path.rename(tmp_path / "log.jsonl.1")
    path.write_text("after_rotation\n")

    deadline = time.time() + 3
    while len(lines) < 2 and time.time() < deadline:
        time.sleep(0.05)

    stop_event.set()
    thread.join(timeout=2)

    assert lines == ["before_rotation", "after_rotation"]


def test_stops_promptly_when_file_never_appears(tmp_path):
    path = tmp_path / "never_created.jsonl"
    tailer = FileTailer(path, poll_interval=0.05)
    stop_event = threading.Event()

    thread = threading.Thread(target=lambda: list(tailer.lines(stop_event.is_set)), daemon=True)
    thread.start()
    time.sleep(0.1)
    stop_event.set()
    thread.join(timeout=2)

    assert not thread.is_alive()
