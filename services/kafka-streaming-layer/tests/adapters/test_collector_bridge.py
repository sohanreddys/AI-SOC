from __future__ import annotations

import json
import threading
import time

from confluent_kafka import Consumer

from streaming_sdk.adapters.collector_bridge import CollectorBridge, FileTailer
from streaming_sdk.producer import IdempotentProducer
from streaming_sdk.topics import RAW_EVENTS


def test_bridges_new_lines_from_a_real_file_to_raw_events_topic(tmp_path, kafka_settings):
    sink_path = tmp_path / "events.jsonl"
    sink_path.write_text("")

    producer = IdempotentProducer(kafka_settings)
    bridge = CollectorBridge(watch_paths=[sink_path], producer=producer, poll_interval=0.1)

    stop = threading.Event()
    thread = threading.Thread(target=bridge.run, args=(stop.is_set,), daemon=True)
    thread.start()
    time.sleep(0.5)

    host_id = f"bridge-test-{tmp_path.name}"
    with open(sink_path, "a") as fh:
        fh.write(json.dumps({"host_id": host_id, "source": "process_monitor", "pid": 1}) + "\n")

    time.sleep(1.0)
    stop.set()
    thread.join(timeout=3)

    assert bridge.events_bridged == 1
    assert bridge.parse_errors == 0

    consumer = Consumer(
        {
            "bootstrap.servers": kafka_settings.bootstrap_servers,
            "group.id": f"verify-bridge-{host_id}",
            "auto.offset.reset": "earliest",
        }
    )
    consumer.subscribe([RAW_EVENTS.name])
    found = None
    deadline = time.time() + 10
    while found is None and time.time() < deadline:
        msg = consumer.poll(1)
        if msg and not msg.error():
            value = json.loads(msg.value())
            if value.get("host_id") == host_id:
                found = (msg.key(), value)
    consumer.close()

    assert found is not None
    key, value = found
    assert key == host_id.encode()
    assert value["source"] == "process_monitor"


def test_malformed_line_increments_parse_errors_not_events_bridged(tmp_path):
    sink_path = tmp_path / "bad.jsonl"
    sink_path.write_text("")
    tailer = FileTailer(sink_path, from_start=False, poll_interval=0.05)

    from streaming_sdk.adapters.collector_bridge import CollectorBridge

    bridge = CollectorBridge.__new__(CollectorBridge)
    bridge.events_bridged = 0
    bridge.parse_errors = 0

    class _NoopProducer:
        def produce(self, *a, **k):
            raise AssertionError("should not produce for malformed input")

    bridge.producer = _NoopProducer()
    bridge._bridge_line("not json")
    assert bridge.parse_errors == 1
    assert bridge.events_bridged == 0
