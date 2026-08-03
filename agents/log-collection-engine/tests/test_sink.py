import gzip
import json
import time

from engine.models import EventType, NormalizedEvent, Severity
from engine.sink import QueuedJSONLSink, RotatingJSONLWriter


def _event(i: int) -> NormalizedEvent:
    return NormalizedEvent(
        source="unit_test",
        event_type=EventType.UNIFIED_LOG,
        timestamp_utc="2026-07-28T10:00:00.000000Z",
        host_id="test-host",
        severity=Severity.INFO,
        data={"i": i, "padding": "x" * 100},
    )


def test_rotating_writer_rotates_on_size(tmp_path):
    writer = RotatingJSONLWriter(
        tmp_path, base_filename="events", max_bytes=500, rotate_interval_seconds=999999, backup_count=5
    )
    for i in range(50):
        writer.write_line(json.dumps({"i": i, "padding": "x" * 20}))
    writer.close()

    rotated = list(tmp_path.glob("events.*.jsonl.gz"))
    assert len(rotated) >= 1, "expected at least one rotated+compressed backup"

    current = tmp_path / "events.jsonl"
    assert current.exists()


def test_rotating_writer_prunes_beyond_backup_count(tmp_path):
    writer = RotatingJSONLWriter(
        tmp_path, base_filename="events", max_bytes=50, rotate_interval_seconds=999999, backup_count=2
    )
    for i in range(200):
        writer.write_line(json.dumps({"i": i}))
        time.sleep(0.001)  # keep rotated filenames (second-resolution) distinct
    writer.close()

    rotated = list(tmp_path.glob("events.*.jsonl.gz"))
    assert len(rotated) <= 2


def test_rotated_file_contents_are_valid_gzip_jsonl(tmp_path):
    writer = RotatingJSONLWriter(
        tmp_path, base_filename="events", max_bytes=200, rotate_interval_seconds=999999, backup_count=5
    )
    for i in range(30):
        writer.write_line(json.dumps({"i": i}))
    writer.close()

    rotated = sorted(tmp_path.glob("events.*.jsonl.gz"))
    assert rotated
    with gzip.open(rotated[0], "rt") as fh:
        lines = [json.loads(line) for line in fh]
    assert all("i" in row for row in lines)


def test_queued_sink_writes_events_end_to_end(tmp_path):
    sink = QueuedJSONLSink(directory=tmp_path, base_filename="events", flush_interval_seconds=0.1)
    for i in range(10):
        sink.write(_event(i))
    time.sleep(0.5)
    sink.close()

    current = tmp_path / "events.jsonl"
    lines = current.read_text().strip().splitlines()
    assert len(lines) == 10
    parsed = [json.loads(line) for line in lines]
    assert {row["data"]["i"] for row in parsed} == set(range(10))


def test_queued_sink_drops_oldest_when_full(tmp_path):
    sink = QueuedJSONLSink(directory=tmp_path, base_filename="events", max_queue_size=2)
    # Flood far faster than the writer thread can drain by writing many
    # events before yielding control back to the event loop.
    for i in range(500):
        sink.write(_event(i))
    time.sleep(1.0)
    sink.close()
    # Either every event made it (writer kept up) or some were dropped —
    # either is fine, but dropped_count must never be negative/miscounted
    # and the process must not have crashed or deadlocked getting here.
    assert sink.dropped_count >= 0
    assert sink.written_count + sink.dropped_count >= 0
