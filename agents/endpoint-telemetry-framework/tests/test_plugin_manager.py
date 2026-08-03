from __future__ import annotations

import time

from etf.dedup import DedupGate
from etf.models import EventType
from etf.plugin_base import CollectorPlugin, PluginManifest
from etf.plugin_manager import PluginManager, PluginState
from etf.sink import TelemetrySink


class _HeartbeatPlugin(CollectorPlugin):
    manifest = PluginManifest(name="heartbeat", source="test_heartbeat", supported_platforms=frozenset({"darwin"}))

    def run(self) -> None:
        while not self.should_stop:
            self.emit(EventType.PLUGIN_HEARTBEAT, {"n": 1})
            time.sleep(0.05)


class _AlwaysCrashesPlugin(CollectorPlugin):
    manifest = PluginManifest(name="crasher", source="test_crasher", supported_platforms=frozenset({"darwin"}))

    def run(self) -> None:
        raise RuntimeError("simulated permanent failure")


class _CrashesTwiceThenWorksPlugin(CollectorPlugin):
    manifest = PluginManifest(name="flaky", source="test_flaky", supported_platforms=frozenset({"darwin"}))
    attempts = 0

    def run(self) -> None:
        type(self).attempts += 1
        if type(self).attempts <= 2:
            raise RuntimeError(f"simulated failure #{type(self).attempts}")
        while not self.should_stop:
            self.emit(EventType.PLUGIN_HEARTBEAT, {})
            time.sleep(0.05)


def test_manager_starts_and_reports_healthy(tmp_path):
    dedup = DedupGate()
    sink = TelemetrySink(tmp_path, flush_interval_seconds=0.1)
    manager = PluginManager([_HeartbeatPlugin(config={}, emit=lambda e: None, host_id="h1")], dedup, sink)
    manager.start()
    try:
        time.sleep(0.2)
        report = manager.health_report()
        assert report["heartbeat"]["state"] == PluginState.HEALTHY.value
    finally:
        manager.stop()
        sink.close()


def test_manager_writes_plugin_events_through_dedup_to_sink(tmp_path):
    dedup = DedupGate(window_seconds=60.0)  # aggressive window so repeated heartbeats dedup
    sink = TelemetrySink(tmp_path, flush_interval_seconds=0.1)
    manager = PluginManager([_HeartbeatPlugin(config={}, emit=lambda e: None, host_id="h1")], dedup, sink)
    manager.start()
    try:
        time.sleep(0.3)
    finally:
        manager.stop()
        sink.close()

    lines = (tmp_path / "etf_events.jsonl").read_text().strip().splitlines()
    # Repeated identical heartbeats within the 60s dedup window should
    # collapse to exactly one line on disk.
    assert len(lines) == 1
    assert dedup.duplicate_count >= 1


def test_circuit_breaker_stops_retrying_a_permanently_broken_plugin(tmp_path):
    dedup = DedupGate()
    sink = TelemetrySink(tmp_path, flush_interval_seconds=0.1)
    manager = PluginManager(
        [_AlwaysCrashesPlugin(config={}, emit=lambda e: None, host_id="h1")],
        dedup, sink,
        max_backoff_seconds=0.05,
        circuit_breaker_threshold=3,
    )
    manager.start()
    try:
        # 3 failures at up to 0.05s backoff each should trip well within 2s.
        deadline = time.time() + 2.0
        while time.time() < deadline:
            if manager.health_report()["crasher"]["state"] == PluginState.FAILED.value:
                break
            time.sleep(0.05)
        report = manager.health_report()
        assert report["crasher"]["state"] == PluginState.FAILED.value
        assert report["crasher"]["restart_count"] == 3
    finally:
        manager.stop()
        sink.close()


def test_plugin_error_events_are_recorded_on_crash(tmp_path):
    dedup = DedupGate()
    sink = TelemetrySink(tmp_path, flush_interval_seconds=0.05)
    manager = PluginManager(
        [_AlwaysCrashesPlugin(config={}, emit=lambda e: None, host_id="h1")],
        dedup, sink,
        max_backoff_seconds=0.05,
        circuit_breaker_threshold=2,
    )
    manager.start()
    try:
        time.sleep(0.5)
    finally:
        manager.stop()
        sink.close()

    lines = (tmp_path / "etf_events.jsonl").read_text().strip().splitlines()
    import json

    error_events = [json.loads(line) for line in lines if json.loads(line)["event_type"] == "plugin_error"]
    assert len(error_events) >= 1
    assert error_events[0]["data"]["plugin"] == "crasher"


def test_plugin_recovers_after_transient_failures(tmp_path):
    _CrashesTwiceThenWorksPlugin.attempts = 0
    dedup = DedupGate()
    sink = TelemetrySink(tmp_path, flush_interval_seconds=0.05)
    manager = PluginManager(
        [_CrashesTwiceThenWorksPlugin(config={}, emit=lambda e: None, host_id="h1")],
        dedup, sink,
        max_backoff_seconds=0.05,
        circuit_breaker_threshold=10,
    )
    manager.start()
    try:
        deadline = time.time() + 2.0
        while time.time() < deadline:
            if manager.health_report()["flaky"]["state"] == PluginState.HEALTHY.value:
                break
            time.sleep(0.05)
        assert manager.health_report()["flaky"]["state"] == PluginState.HEALTHY.value
        assert _CrashesTwiceThenWorksPlugin.attempts == 3
    finally:
        manager.stop()
        sink.close()


def test_stop_marks_plugins_stopped_not_failed(tmp_path):
    dedup = DedupGate()
    sink = TelemetrySink(tmp_path, flush_interval_seconds=0.1)
    manager = PluginManager([_HeartbeatPlugin(config={}, emit=lambda e: None, host_id="h1")], dedup, sink)
    manager.start()
    time.sleep(0.2)
    manager.stop()
    sink.close()

    assert manager.health_report()["heartbeat"]["state"] == PluginState.STOPPED.value


def test_correlation_hooks_see_every_event_before_dedup(tmp_path):
    seen = []
    dedup = DedupGate()
    sink = TelemetrySink(tmp_path, flush_interval_seconds=0.1)
    manager = PluginManager(
        [_HeartbeatPlugin(config={}, emit=lambda e: None, host_id="h1")],
        dedup, sink,
        on_correlated_event=[seen.append],
    )
    manager.start()
    try:
        time.sleep(0.2)
    finally:
        manager.stop()
        sink.close()

    assert len(seen) >= 1
    assert seen[0].source == "test_heartbeat"
