from __future__ import annotations

import threading
import time

from etf.models import EventType, Severity
from etf.plugins.file_activity import FileActivityPlugin


def test_source_matches_log_normalization_engines_registry_key():
    assert FileActivityPlugin.manifest.source == "file_monitor"


def test_detects_a_real_file_creation(tmp_path):
    events = []
    plugin = FileActivityPlugin(config={"watch_paths": [str(tmp_path)]}, emit=events.append, host_id="h1")
    run_thread = threading.Thread(target=plugin.run, daemon=True)
    run_thread.start()
    time.sleep(0.3)  # let the real FSEvents observer attach

    target = tmp_path / "new_file.txt"
    target.write_text("hello")
    time.sleep(0.5)  # real FSEvents delivery latency
    plugin.stop()
    run_thread.join(timeout=2)

    created = [e for e in events if e.event_type == EventType.FILE_CREATED]
    assert any(e.data["path"] == str(target) for e in created)


def test_detects_a_real_file_modification(tmp_path):
    target = tmp_path / "existing.txt"
    target.write_text("v1")

    events = []
    plugin = FileActivityPlugin(config={"watch_paths": [str(tmp_path)]}, emit=events.append, host_id="h1")
    run_thread = threading.Thread(target=plugin.run, daemon=True)
    run_thread.start()
    time.sleep(0.3)

    target.write_text("v2")
    time.sleep(0.5)
    plugin.stop()
    run_thread.join(timeout=2)

    modified = [e for e in events if e.event_type in (EventType.FILE_MODIFIED, EventType.FILE_CREATED)]
    assert any(e.data["path"] == str(target) for e in modified)


def test_launch_agents_path_gets_high_severity(tmp_path):
    launch_agents = tmp_path / "LaunchAgents"
    launch_agents.mkdir()

    events = []
    plugin = FileActivityPlugin(config={"watch_paths": [str(launch_agents)]}, emit=events.append, host_id="h1")
    run_thread = threading.Thread(target=plugin.run, daemon=True)
    run_thread.start()
    time.sleep(0.3)

    (launch_agents / "evil.plist").write_text("<plist/>")
    time.sleep(0.5)
    plugin.stop()
    run_thread.join(timeout=2)

    created = [e for e in events if e.event_type == EventType.FILE_CREATED]
    assert any(e.severity == Severity.HIGH for e in created)


def test_sudoers_path_gets_high_severity_regression():
    # Regression guard for docs/ENTERPRISE_SECURITY_REVIEW.md §6: the
    # original marker list only elevated severity for the literal
    # "/etc/hosts" path, even though the same wide /etc watch also
    # observes /etc/sudoers and /etc/pam.d/* tampering.
    from etf.plugins.file_activity import _HIGH_VALUE_MARKERS

    assert "/etc/sudoers" in _HIGH_VALUE_MARKERS
    assert "/etc/pam.d" in _HIGH_VALUE_MARKERS


def test_raises_plugin_error_when_no_watch_paths_exist(tmp_path):
    from etf.plugin_base import PluginError

    plugin = FileActivityPlugin(
        config={"watch_paths": [str(tmp_path / "does" / "not" / "exist")]},
        emit=lambda e: None,
        host_id="h1",
    )
    try:
        plugin.run()
        assert False, "expected PluginError"
    except PluginError:
        pass
