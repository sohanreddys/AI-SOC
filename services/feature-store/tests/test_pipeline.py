from __future__ import annotations

import json
import threading
import time
from pathlib import Path

from feature_store.models import EntityType
from feature_store.pipeline import FeatureComputationEngine


def _auth_failure_event(host="h1", ts_offset=0):
    return {
        "source": "macos_auth_log", "event_type": "auth_event", "host_id": host,
        "data": {"process": "sudo", "subsystem": "com.apple.authorization",
                  "message": "Authentication failed for user admin", "result": "failure"},
    }


def _process_start_event(host="h1", name="bash"):
    return {
        "source": "process_monitor", "event_type": "process_start", "host_id": host,
        "data": {"pid": 1, "ppid": 1, "name": name, "exe": f"/bin/{name}", "cmdline": [name], "username": "admin"},
    }


def test_process_event_updates_online_store(online_store, offline_store):
    engine = FeatureComputationEngine(online_store=online_store, offline_store=offline_store)
    now = time.time()
    for _ in range(3):
        engine.process_event(_auth_failure_event(), event_timestamp=now)

    result = online_store.read(EntityType.USER, "admin", "auth.failed_login_count", 1, "1h")
    assert result.value == 3.0


def test_process_event_ignores_events_nothing_matches(online_store, offline_store):
    engine = FeatureComputationEngine(online_store=online_store, offline_store=offline_store)
    updates = engine.process_event({"source": "totally_unrecognized", "event_type": "noise"})
    assert updates == 0
    assert engine.events_processed == 1


def test_distinct_count_feature_updates_correctly(online_store, offline_store):
    engine = FeatureComputationEngine(online_store=online_store, offline_store=offline_store)
    now = time.time()
    for name in ("bash", "curl", "bash"):
        engine.process_event(_process_start_event(name=name), event_timestamp=now)

    result = online_store.read(EntityType.HOST, "h1", "process.distinct_names", 1, "1h")
    assert result.value == 2.0  # bash, curl


def test_materialize_snapshot_writes_offline_rows_for_active_keys(online_store, offline_store):
    engine = FeatureComputationEngine(online_store=online_store, offline_store=offline_store)
    now = time.time()
    engine.process_event(_auth_failure_event(), event_timestamp=now)

    written = engine.materialize_snapshot(as_of=now + 1)
    assert written > 0

    offline_result = offline_store.get_as_of(EntityType.USER, "admin", "auth.failed_login_count", 1, "1h", as_of=now + 1)
    assert offline_result.value == 1.0


def test_materialize_snapshot_without_offline_store_is_a_noop(online_store):
    engine = FeatureComputationEngine(online_store=online_store, offline_store=None)
    engine.process_event(_auth_failure_event())
    assert engine.materialize_snapshot() == 0


def test_run_from_file_processes_appended_lines_and_materializes(online_store, offline_store, tmp_path):
    sink_path = tmp_path / "events.jsonl"
    sink_path.write_text("")

    engine = FeatureComputationEngine(online_store=online_store, offline_store=offline_store)
    stop = threading.Event()
    thread = threading.Thread(
        target=engine.run_from_file, args=(sink_path, stop.is_set), kwargs={"poll_interval": 0.1, "materialize_interval": 100}, daemon=True,
    )
    thread.start()
    time.sleep(0.4)

    with open(sink_path, "a") as fh:
        fh.write(json.dumps(_process_start_event(host="tail-host")) + "\n")

    deadline = time.time() + 5
    while engine.events_processed == 0 and time.time() < deadline:
        time.sleep(0.1)
    stop.set()
    thread.join(timeout=3)

    assert engine.events_processed == 1
    # final materialize_snapshot() on clean shutdown should have written rows
    result = offline_store.get_as_of(EntityType.HOST, "tail-host", "process.exec_count", 1, "1h")
    assert result is not None
    assert result.value == 1.0
