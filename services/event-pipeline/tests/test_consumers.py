from __future__ import annotations

import asyncio
import json

import pytest
from websockets.asyncio.client import connect as ws_connect

from pipeline.consumers.alert_notifier import AlertNotifier
from pipeline.consumers.archive_sink import ArchiveSink
from pipeline.consumers.metrics_aggregator import MetricsAggregator
from pipeline.consumers.websocket_broadcaster import WebSocketBroadcaster

from .conftest import free_port, make_event


async def _cancel(task: "asyncio.Task") -> None:
    task.cancel()
    try:
        await task
    except asyncio.CancelledError:
        pass


# -- WebSocketBroadcaster --


async def test_websocket_broadcaster_delivers_to_connected_client():
    port = free_port()
    broadcaster = WebSocketBroadcaster("127.0.0.1", port)
    queue: "asyncio.Queue" = asyncio.Queue()
    task = asyncio.create_task(broadcaster.run(queue))
    try:
        await asyncio.sleep(0.2)
        async with ws_connect(f"ws://127.0.0.1:{port}") as client:
            await asyncio.sleep(0.1)
            await queue.put(make_event(1, severity="critical"))
            raw = await asyncio.wait_for(client.recv(), timeout=5)
            message = json.loads(raw)
            assert message["type"] == "pipeline_event"
            assert message["severity"] == "critical"
            assert message["event_id"] == "1"
    finally:
        await _cancel(task)


async def test_websocket_broadcaster_ok_with_no_clients():
    port = free_port()
    broadcaster = WebSocketBroadcaster("127.0.0.1", port)
    queue: "asyncio.Queue" = asyncio.Queue()
    task = asyncio.create_task(broadcaster.run(queue))
    try:
        await asyncio.sleep(0.2)
        await queue.put(make_event(1))
        await asyncio.sleep(0.1)
        assert broadcaster.connected_clients == 0
    finally:
        await _cancel(task)


async def test_websocket_broadcaster_tracks_multiple_clients():
    port = free_port()
    broadcaster = WebSocketBroadcaster("127.0.0.1", port)
    queue: "asyncio.Queue" = asyncio.Queue()
    task = asyncio.create_task(broadcaster.run(queue))
    try:
        await asyncio.sleep(0.2)
        async with ws_connect(f"ws://127.0.0.1:{port}") as c1, ws_connect(
            f"ws://127.0.0.1:{port}"
        ) as c2:
            await asyncio.sleep(0.1)
            assert broadcaster.connected_clients == 2
            await queue.put(make_event(1))
            m1 = json.loads(await asyncio.wait_for(c1.recv(), timeout=5))
            m2 = json.loads(await asyncio.wait_for(c2.recv(), timeout=5))
            assert m1["event_id"] == m2["event_id"] == "1"
    finally:
        await _cancel(task)


# -- ArchiveSink --


async def test_archive_sink_flushes_on_batch_size(tmp_path):
    path = tmp_path / "archive.jsonl"
    sink = ArchiveSink(path, flush_batch=3, flush_interval_seconds=60)
    queue: "asyncio.Queue" = asyncio.Queue()
    task = asyncio.create_task(sink.run(queue))
    try:
        for i in range(3):
            await queue.put(make_event(i))
        await asyncio.sleep(0.2)
        lines = path.read_text().strip().splitlines()
        assert len(lines) == 3
    finally:
        await _cancel(task)


async def test_archive_sink_flushes_on_interval_even_below_batch_size(tmp_path):
    path = tmp_path / "archive.jsonl"
    sink = ArchiveSink(path, flush_batch=1000, flush_interval_seconds=0.2)
    queue: "asyncio.Queue" = asyncio.Queue()
    task = asyncio.create_task(sink.run(queue))
    try:
        await queue.put(make_event(1))
        await asyncio.sleep(0.5)
        lines = path.read_text().strip().splitlines()
        assert len(lines) == 1
    finally:
        await _cancel(task)


async def test_archive_sink_flushes_remaining_buffer_on_cancellation(tmp_path):
    path = tmp_path / "archive.jsonl"
    sink = ArchiveSink(path, flush_batch=1000, flush_interval_seconds=60)
    queue: "asyncio.Queue" = asyncio.Queue()
    task = asyncio.create_task(sink.run(queue))
    await queue.put(make_event(1))
    await asyncio.sleep(0.1)
    assert not path.exists()
    await _cancel(task)
    lines = path.read_text().strip().splitlines()
    assert len(lines) == 1


async def test_flush_does_not_drop_buffered_events_when_the_write_fails(tmp_path, monkeypatch):
    # Regression guard for docs/ENTERPRISE_SECURITY_REVIEW.md §5: the
    # previous _flush() cleared self._buffer *before* confirming
    # _write_batch succeeded ("batch, self._buffer = self._buffer, []"),
    # so any write failure (disk full, a permission error, a transient
    # I/O error) permanently discarded up to flush_batch events -- on the
    # one consumer this project's own docstring says exists specifically
    # so "losing archive entries under load would defeat the point of
    # having a durable sink at all."
    #
    # Calling _flush() directly (not via run()) isolates exactly the
    # buffer-clearing bug this fixes: run()'s own try/finally happens to
    # retry once on the way out when a write fails (finally: await
    # self._flush()), which would have partially masked this regression
    # if tested only through run().
    path = tmp_path / "archive.jsonl"
    sink = ArchiveSink(path, flush_batch=1000, flush_interval_seconds=60)
    sink._buffer = [json.dumps(make_event(1).to_ws_message()), json.dumps(make_event(2).to_ws_message())]

    def failing_write_batch(batch: list[str]) -> None:
        raise OSError("simulated disk-full")

    monkeypatch.setattr(sink, "_write_batch", failing_write_batch)

    with pytest.raises(OSError):
        await sink._flush()

    # The failed write must not have silently discarded the events.
    assert len(sink._buffer) == 2
    assert not path.exists()


async def test_archive_sink_recovers_buffered_events_on_the_retry_after_run_exits(tmp_path, monkeypatch):
    # End-to-end: run()'s own finally-clause flush means a single
    # transient write failure is retried once automatically before the
    # task exits (the Supervisor would restart it for anything beyond
    # that) -- confirms the events survive that whole cycle, not just the
    # isolated _flush() call above.
    path = tmp_path / "archive.jsonl"
    sink = ArchiveSink(path, flush_batch=2, flush_interval_seconds=60)

    real_write_batch = sink._write_batch
    call_count = 0

    def flaky_write_batch(batch: list[str]) -> None:
        nonlocal call_count
        call_count += 1
        if call_count == 1:
            raise OSError("simulated disk-full on first write attempt")
        real_write_batch(batch)

    monkeypatch.setattr(sink, "_write_batch", flaky_write_batch)

    queue: "asyncio.Queue" = asyncio.Queue()
    task = asyncio.create_task(sink.run(queue))
    await queue.put(make_event(1))
    await queue.put(make_event(2))
    await asyncio.sleep(0.2)  # reaches flush_batch, first flush raises

    with pytest.raises(OSError):
        await task  # run() propagates the original failure after its finally-retry

    # run()'s finally: await self._flush() retried once on the way out,
    # and that second attempt succeeded -- no event was lost overall.
    assert call_count == 2
    lines = path.read_text().strip().splitlines()
    ids = {json.loads(line)["event_id"] for line in lines}
    assert ids == {"1", "2"}


# -- MetricsAggregator --


async def test_metrics_aggregator_counts_by_severity_and_source():
    agg = MetricsAggregator(log_interval_seconds=60, window_seconds=60)
    queue: "asyncio.Queue" = asyncio.Queue()
    task = asyncio.create_task(agg.run(queue))
    try:
        await queue.put(make_event(1, severity="critical", source="detection"))
        await queue.put(make_event(2, severity="critical", source="detection"))
        await queue.put(make_event(3, severity="low", source="collection"))
        await asyncio.sleep(0.1)
        snap = agg.snapshot
        assert snap["total"] == 3
        assert snap["severities"]["critical"] == 2
        assert snap["severities"]["low"] == 1
        assert snap["sources"]["detection"] == 2
    finally:
        await _cancel(task)


async def test_metrics_aggregator_evicts_events_outside_window():
    agg = MetricsAggregator(log_interval_seconds=60, window_seconds=0.2)
    queue: "asyncio.Queue" = asyncio.Queue()
    task = asyncio.create_task(agg.run(queue))
    try:
        await queue.put(make_event(1))
        await asyncio.sleep(0.05)
        assert agg.window_count == 1

        await asyncio.sleep(0.3)  # older than the window now
        await queue.put(make_event(2))  # triggers eviction on record
        await asyncio.sleep(0.05)
        assert agg.window_count == 1
        assert agg.snapshot["total"] == 2  # lifetime total is unaffected by windowing
    finally:
        await _cancel(task)


# -- AlertNotifier --


async def test_alert_notifier_only_counts_events_above_threshold():
    notifier = AlertNotifier(severity_threshold=("critical", "high"))
    queue: "asyncio.Queue" = asyncio.Queue()
    task = asyncio.create_task(notifier.run(queue))
    try:
        await queue.put(make_event(1, severity="critical"))
        await queue.put(make_event(2, severity="low"))
        await queue.put(make_event(3, severity="high"))
        await queue.put(make_event(4, severity="info"))
        await asyncio.sleep(0.1)
        assert notifier.notified == 2
    finally:
        await _cancel(task)
