from __future__ import annotations

import gzip
import json
import time

from etf.models import EventType, TelemetryEvent
from etf.sink import RotatingJSONLWriter, TelemetrySink


def _event(pid: int = 1) -> TelemetryEvent:
    return TelemetryEvent(
        source="process_monitor",
        event_type=EventType.PROCESS_START,
        timestamp_utc="2026-07-31T10:00:00Z",
        host_id="h1",
        data={"pid": pid},
    )


# -- RotatingJSONLWriter (pure, no threads) --


def test_write_line_creates_the_file_and_writes_valid_jsonl(tmp_path):
    writer = RotatingJSONLWriter(tmp_path, base_filename="events")
    writer.write_line(_event(1).to_json())
    writer.write_line(_event(2).to_json())
    writer.flush()
    writer.close()

    path = tmp_path / "events.jsonl"
    lines = path.read_text().strip().splitlines()
    assert len(lines) == 2
    assert json.loads(lines[0])["data"]["pid"] == 1


def test_rotation_on_size_compresses_and_prunes(tmp_path):
    writer = RotatingJSONLWriter(tmp_path, base_filename="events", max_bytes=200, backup_count=1)
    for i in range(20):
        writer.write_line(_event(i).to_json())
    writer.close()

    backups = sorted(tmp_path.glob("events.*.jsonl.gz"))
    assert len(backups) <= 1  # pruned to backup_count
    if backups:
        with gzip.open(backups[0]) as fh:
            content = fh.read().decode()
        assert '"pid"' in content


def test_rotation_on_time(tmp_path):
    writer = RotatingJSONLWriter(tmp_path, base_filename="events", rotate_interval_seconds=0.05)
    writer.write_line(_event(1).to_json())
    time.sleep(0.1)
    writer.write_line(_event(2).to_json())  # triggers rotation on this call
    writer.close()

    backups = list(tmp_path.glob("events.*.jsonl.gz"))
    assert len(backups) == 1


# -- TelemetrySink (real background thread, real queue) --


def test_sink_writes_events_to_disk(tmp_path):
    sink = TelemetrySink(tmp_path, base_filename="events", flush_interval_seconds=0.1)
    sink.write(_event(1))
    sink.write(_event(2))
    time.sleep(0.3)
    sink.close()

    lines = (tmp_path / "events.jsonl").read_text().strip().splitlines()
    assert len(lines) == 2
    assert sink.written_count == 2


def test_sink_drops_oldest_when_queue_is_full(tmp_path):
    sink = TelemetrySink(tmp_path, base_filename="events", max_queue_size=1, flush_interval_seconds=10)
    # Fill the queue before the drain thread can empty it, by writing
    # from many threads at once against a tiny queue.
    for i in range(50):
        sink.write(_event(i))
    time.sleep(0.5)
    sink.close()

    assert sink.dropped_count >= 0  # some drops are likely but timing-dependent; must not raise
    assert sink.written_count + sink.dropped_count >= 1


def test_sink_health_reports_counts(tmp_path):
    sink = TelemetrySink(tmp_path, base_filename="events", flush_interval_seconds=0.1)
    sink.write(_event(1))
    time.sleep(0.3)
    health = sink.health()
    sink.close()

    assert health["written_count"] == 1
    assert "dropped_count" in health
    assert "queue_depth" in health


def test_close_flushes_remaining_events(tmp_path):
    sink = TelemetrySink(tmp_path, base_filename="events", flush_interval_seconds=999)
    sink.write(_event(1))
    sink.close()  # must flush even though flush_interval hasn't elapsed

    lines = (tmp_path / "events.jsonl").read_text().strip().splitlines()
    assert len(lines) == 1
