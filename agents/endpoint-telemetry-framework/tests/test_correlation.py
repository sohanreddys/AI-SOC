from __future__ import annotations

import time

from etf.correlation.persistence_detector import PersistenceDetector
from etf.models import EventType, TelemetryEvent


def _artifact_event(source: str, program_path: str) -> TelemetryEvent:
    return TelemetryEvent(
        source=source,
        event_type=EventType.LAUNCH_AGENT_WRITE if source == "launch_agent" else EventType.LAUNCH_DAEMON_WRITE,
        timestamp_utc="2026-07-31T10:00:00Z",
        host_id="h1",
        data={"program_path": program_path},
    )


def _process_event(exe: str, pid: int = 123) -> TelemetryEvent:
    return TelemetryEvent(
        source="process_monitor",
        event_type=EventType.PROCESS_START,
        timestamp_utc="2026-07-31T10:00:05Z",
        host_id="h1",
        data={"pid": pid, "exe": exe},
    )


def test_matching_process_after_artifact_write_emits_a_persistence_chain():
    chains = []
    detector = PersistenceDetector(emit_chain=chains.append, host_id="h1", window_seconds=30.0)

    detector.observe(_artifact_event("launch_agent", "/Users/x/Library/LaunchAgents/evil.plist"))
    process = _process_event("/Users/x/Library/LaunchAgents/evil.plist")
    detector.observe(process)

    assert len(chains) == 1
    chain = chains[0]
    assert chain.event_type == EventType.PERSISTENCE_CHAIN
    assert chain.data["technique_id"] == "T1547.011"
    assert chain.data["artifact_source"] == "launch_agent"
    assert chain.data["process_pid"] == 123
    assert detector.chains_detected == 1


def test_matching_process_gets_correlation_id_tagged_in_place():
    chains = []
    detector = PersistenceDetector(emit_chain=chains.append, host_id="h1")

    detector.observe(_artifact_event("launch_agent", "/tmp/x.plist"))
    process = _process_event("/tmp/x.plist")
    assert process.correlation_id is None
    detector.observe(process)
    assert process.correlation_id is not None
    assert process.correlation_id == chains[0].correlation_id


def test_launch_daemon_maps_to_correct_technique():
    chains = []
    detector = PersistenceDetector(emit_chain=chains.append, host_id="h1")
    detector.observe(TelemetryEvent(
        source="launch_daemon", event_type=EventType.LAUNCH_DAEMON_WRITE,
        timestamp_utc="t", host_id="h1", data={"program_path": "/tmp/d"},
    ))
    detector.observe(_process_event("/tmp/d"))
    assert chains[0].data["technique_id"] == "T1543.001"


def test_scheduled_task_maps_to_correct_technique():
    chains = []
    detector = PersistenceDetector(emit_chain=chains.append, host_id="h1")
    detector.observe(TelemetryEvent(
        source="scheduled_task", event_type=EventType.SCHEDULED_TASK_REGISTERED,
        timestamp_utc="t", host_id="h1", data={"program_path": "/tmp/s"},
    ))
    detector.observe(_process_event("/tmp/s"))
    assert chains[0].data["technique_id"] == "T1053"


def test_process_start_with_no_matching_artifact_emits_nothing():
    chains = []
    detector = PersistenceDetector(emit_chain=chains.append, host_id="h1")
    detector.observe(_process_event("/usr/bin/legit-tool"))
    assert chains == []
    assert detector.chains_detected == 0


def test_unrelated_event_types_are_ignored():
    chains = []
    detector = PersistenceDetector(emit_chain=chains.append, host_id="h1")
    detector.observe(TelemetryEvent(
        source="network_monitor", event_type=EventType.NETWORK_CONNECTION_OPEN,
        timestamp_utc="t", host_id="h1", data={},
    ))
    assert chains == []
    assert detector.pending_count == 0


def test_artifact_expires_outside_the_correlation_window():
    chains = []
    detector = PersistenceDetector(emit_chain=chains.append, host_id="h1", window_seconds=0.1)
    detector.observe(_artifact_event("launch_agent", "/tmp/x.plist"))
    time.sleep(0.15)
    detector.observe(_process_event("/tmp/x.plist"))  # too late -- artifact already evicted
    assert chains == []


def test_pending_table_is_bounded_by_max_tracked():
    detector = PersistenceDetector(emit_chain=lambda e: None, host_id="h1", window_seconds=60.0, max_tracked=3)
    for i in range(10):
        detector.observe(_artifact_event("launch_agent", f"/tmp/{i}.plist"))
    assert detector.pending_count <= 3


def test_observe_never_raises_even_on_malformed_event_data():
    detector = PersistenceDetector(emit_chain=lambda e: None, host_id="h1")
    malformed = TelemetryEvent(
        source="launch_agent", event_type=EventType.LAUNCH_AGENT_WRITE,
        timestamp_utc="t", host_id="h1", data={},  # missing program_path entirely
    )
    detector.observe(malformed)  # must not raise
    assert detector.pending_count == 0


def test_wired_into_a_real_plugin_manager_writes_the_chain_to_disk(tmp_path):
    # End-to-end: the exact wiring order main.py uses -- PluginManager
    # constructed first, then PersistenceDetector given manager.handle_event
    # as its emit_chain, then registered back via add_correlation_hook().
    # Proves the circular-dependency resolution actually works, not just
    # that PersistenceDetector is correct in isolation.
    import json

    from etf.dedup import DedupGate
    from etf.plugin_manager import PluginManager
    from etf.sink import TelemetrySink

    dedup = DedupGate()
    sink = TelemetrySink(tmp_path, flush_interval_seconds=0.05)
    manager = PluginManager([], dedup, sink)
    detector = PersistenceDetector(emit_chain=manager.handle_event, host_id="h1", window_seconds=30.0)
    manager.add_correlation_hook(detector.observe)

    manager.handle_event(_artifact_event("launch_agent", "/tmp/e2e.plist"))
    manager.handle_event(_process_event("/tmp/e2e.plist"))
    time.sleep(0.2)
    sink.close()

    lines = (tmp_path / "etf_events.jsonl").read_text().strip().splitlines()
    records = [json.loads(line) for line in lines]
    chain_records = [r for r in records if r["event_type"] == "persistence_chain"]
    assert len(chain_records) == 1
    assert chain_records[0]["data"]["technique_id"] == "T1547.011"
    # The artifact-write event and the process-start event both made it
    # to disk too -- the chain event supplements, doesn't replace them.
    assert len(records) == 3
