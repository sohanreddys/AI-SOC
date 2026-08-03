from __future__ import annotations

import asyncio
import json

from pipeline.bus import EventBus
from pipeline.config import SourceSpec
from pipeline.producers.file_watch_producer import FileWatchProducer


async def _cancel(task: "asyncio.Task") -> None:
    task.cancel()
    try:
        await task
    except asyncio.CancelledError:
        pass


async def test_producer_picks_up_lines_appended_after_startup(tmp_path):
    target = tmp_path / "detections.jsonl"
    target.write_text("")
    bus = EventBus()
    q = bus.subscribe("test", maxsize=100)
    producer = FileWatchProducer(SourceSpec("detection", target))
    task = asyncio.create_task(producer.run(bus))
    try:
        await asyncio.sleep(0.3)  # let the fs watcher attach
        with open(target, "a") as fh:
            fh.write(json.dumps({"detection_id": "d1", "severity": "high", "host": "h1"}) + "\n")
        event = await asyncio.wait_for(q.get(), timeout=5)
        assert event.event_id == "d1"
        assert event.severity == "high"
        assert event.host == "h1"
    finally:
        await _cancel(task)


async def test_producer_default_does_not_replay_pre_existing_content(tmp_path):
    target = tmp_path / "detections.jsonl"
    target.write_text(json.dumps({"detection_id": "old"}) + "\n")
    bus = EventBus()
    q = bus.subscribe("test", maxsize=100)
    producer = FileWatchProducer(SourceSpec("detection", target))  # from_start=False
    task = asyncio.create_task(producer.run(bus))
    try:
        await asyncio.sleep(0.3)
        assert q.qsize() == 0

        with open(target, "a") as fh:
            fh.write(json.dumps({"detection_id": "new"}) + "\n")
        event = await asyncio.wait_for(q.get(), timeout=5)
        assert event.event_id == "new"
    finally:
        await _cancel(task)


async def test_producer_from_start_reads_pre_existing_content(tmp_path):
    target = tmp_path / "detections.jsonl"
    target.write_text(json.dumps({"detection_id": "old"}) + "\n")
    bus = EventBus()
    q = bus.subscribe("test", maxsize=100)
    producer = FileWatchProducer(SourceSpec("detection", target), from_start=True)
    task = asyncio.create_task(producer.run(bus))
    try:
        event = await asyncio.wait_for(q.get(), timeout=5)
        assert event.event_id == "old"
    finally:
        await _cancel(task)


async def test_producer_survives_file_rotation(tmp_path):
    target = tmp_path / "detections.jsonl"
    target.write_text("")
    bus = EventBus()
    q = bus.subscribe("test", maxsize=100)
    producer = FileWatchProducer(SourceSpec("detection", target))
    task = asyncio.create_task(producer.run(bus))
    try:
        await asyncio.sleep(0.3)
        with open(target, "a") as fh:
            fh.write(json.dumps({"detection_id": "before"}) + "\n")
        first = await asyncio.wait_for(q.get(), timeout=5)
        assert first.event_id == "before"

        target.unlink()
        target.write_text(json.dumps({"detection_id": "after"}) + "\n")
        second = await asyncio.wait_for(q.get(), timeout=5)
        assert second.event_id == "after"
    finally:
        await _cancel(task)


async def test_producer_skips_malformed_json_lines(tmp_path):
    target = tmp_path / "detections.jsonl"
    target.write_text("")
    bus = EventBus()
    q = bus.subscribe("test", maxsize=100)
    producer = FileWatchProducer(SourceSpec("detection", target))
    task = asyncio.create_task(producer.run(bus))
    try:
        await asyncio.sleep(0.3)
        with open(target, "a") as fh:
            fh.write("not valid json\n")
            fh.write(json.dumps({"detection_id": "good"}) + "\n")
        event = await asyncio.wait_for(q.get(), timeout=5)
        assert event.event_id == "good"
        assert q.empty()
    finally:
        await _cancel(task)


def test_ensure_open_closes_the_previous_handle_before_reopening(tmp_path):
    # Regression guard for docs/ENTERPRISE_SECURITY_REVIEW.md §4: this
    # method runs at the start of every run() invocation, and run() is
    # exactly what the Supervisor calls again after every crash/exception
    # -- a producer that crash-loops used to leak one file descriptor per
    # restart. Calling _ensure_open() directly, twice, on the same
    # producer instance mirrors what "restart after a crash" actually
    # looks like without needing to force a real crash-restart cycle.
    target = tmp_path / "detections.jsonl"
    target.write_text("")
    producer = FileWatchProducer(SourceSpec("detection", target))

    producer._ensure_open()
    first_handle = producer._fh
    assert first_handle is not None and not first_handle.closed

    producer._ensure_open()
    second_handle = producer._fh
    assert second_handle is not first_handle
    assert first_handle.closed, "the handle from the first _ensure_open() call must be closed, not leaked"
    assert not second_handle.closed

    second_handle.close()
