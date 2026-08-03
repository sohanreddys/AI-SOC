from __future__ import annotations

from etf.models import EventType, Severity
from etf.plugin_base import CollectorPlugin, PluginManifest, current_platform


class _EchoPlugin(CollectorPlugin):
    manifest = PluginManifest(
        name="echo",
        source="test_echo",
        supported_platforms=frozenset({"darwin"}),
        description="test-only plugin",
    )

    def run(self) -> None:
        # Not exercised by these tests (none call .run() directly) -- just
        # satisfies the abstract method with a real, non-busy-looping body.
        self.emit(EventType.PLUGIN_HEARTBEAT, {"ok": True})


def test_emit_builds_a_telemetry_event_with_this_plugins_source():
    seen = []
    plugin = _EchoPlugin(config={}, emit=seen.append, host_id="h1")
    plugin.emit(EventType.PLUGIN_HEARTBEAT, {"a": 1}, severity=Severity.LOW)

    assert len(seen) == 1
    event = seen[0]
    assert event.source == "test_echo"
    assert event.event_type == EventType.PLUGIN_HEARTBEAT
    assert event.severity == Severity.LOW
    assert event.data == {"a": 1}
    assert event.host_id == "h1"


def test_emit_updates_last_event_at():
    plugin = _EchoPlugin(config={}, emit=lambda e: None, host_id="h1")
    assert plugin.last_event_at is None
    plugin.emit(EventType.PLUGIN_HEARTBEAT, {})
    assert plugin.last_event_at is not None


def test_stop_sets_should_stop():
    plugin = _EchoPlugin(config={}, emit=lambda e: None, host_id="h1")
    assert plugin.should_stop is False
    plugin.stop()
    assert plugin.should_stop is True


def test_is_healthy_reflects_should_stop_by_default():
    plugin = _EchoPlugin(config={}, emit=lambda e: None, host_id="h1")
    assert plugin.is_healthy() is True
    plugin.stop()
    assert plugin.is_healthy() is False


def test_platform_supported_reflects_manifest():
    assert _EchoPlugin.platform_supported(platform="darwin") is True
    assert _EchoPlugin.platform_supported(platform="win32") is False


def test_current_platform_returns_a_real_sys_platform_value():
    import sys

    assert current_platform() == sys.platform


def test_manifest_is_frozen_and_hashable():
    m1 = PluginManifest(name="a", source="a", supported_platforms=frozenset({"darwin"}))
    m2 = PluginManifest(name="a", source="a", supported_platforms=frozenset({"darwin"}))
    assert m1 == m2
    assert hash(m1) == hash(m2)


def test_correlation_id_and_ancestry_flow_through_emit():
    from etf.models import ProcessAncestor

    seen = []
    plugin = _EchoPlugin(config={}, emit=seen.append, host_id="h1")
    plugin.emit(
        EventType.PROCESS_START,
        {"pid": 1},
        correlation_id="corr-1",
        process_ancestry=[ProcessAncestor(pid=1, name="launchd")],
    )
    assert seen[0].correlation_id == "corr-1"
    assert seen[0].process_ancestry == [ProcessAncestor(pid=1, name="launchd")]
