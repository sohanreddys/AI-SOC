from __future__ import annotations

import plistlib
import threading
import time

from etf.models import EventType, Severity
from etf.plugins.launch_agent import LaunchAgentPlugin


def test_source_and_manifest():
    assert LaunchAgentPlugin.manifest.source == "launch_agent"
    assert LaunchAgentPlugin.manifest.requires_privilege is False


def test_detects_a_real_plist_write_and_extracts_program_path(tmp_path):
    events = []
    plugin = LaunchAgentPlugin(config={"watch_paths": [str(tmp_path)]}, emit=events.append, host_id="h1")
    run_thread = threading.Thread(target=plugin.run, daemon=True)
    run_thread.start()
    time.sleep(0.3)

    target = tmp_path / "com.evil.persist.plist"
    with open(target, "wb") as fh:
        plistlib.dump({
            "Label": "com.evil.persist",
            "ProgramArguments": ["/tmp/evil_binary", "--daemonize"],
            "RunAtLoad": True,
        }, fh)
    time.sleep(0.6)
    plugin.stop()
    run_thread.join(timeout=2)

    writes = [e for e in events if e.event_type == EventType.LAUNCH_AGENT_WRITE]
    matching = [e for e in writes if e.data.get("path") == str(target)]
    assert len(matching) >= 1
    event = matching[0]
    assert event.data["program_path"] == "/tmp/evil_binary"
    assert event.data["label"] == "com.evil.persist"
    assert event.severity == Severity.HIGH
    assert event.source == "launch_agent"


def test_falls_back_to_program_key_when_no_programarguments(tmp_path):
    events = []
    plugin = LaunchAgentPlugin(config={"watch_paths": [str(tmp_path)]}, emit=events.append, host_id="h1")
    run_thread = threading.Thread(target=plugin.run, daemon=True)
    run_thread.start()
    time.sleep(0.3)

    target = tmp_path / "com.example.plist"
    with open(target, "wb") as fh:
        plistlib.dump({"Label": "com.example", "Program": "/usr/local/bin/tool"}, fh)
    time.sleep(0.6)
    plugin.stop()
    run_thread.join(timeout=2)

    writes = [e for e in events if e.event_type == EventType.LAUNCH_AGENT_WRITE]
    assert any(e.data.get("program_path") == "/usr/local/bin/tool" for e in writes)


def test_malformed_plist_reports_write_without_crashing(tmp_path):
    events = []
    plugin = LaunchAgentPlugin(config={"watch_paths": [str(tmp_path)]}, emit=events.append, host_id="h1")
    run_thread = threading.Thread(target=plugin.run, daemon=True)
    run_thread.start()
    time.sleep(0.3)

    target = tmp_path / "broken.plist"
    target.write_text("this is not a valid plist")
    time.sleep(0.6)
    plugin.stop()
    run_thread.join(timeout=2)

    writes = [e for e in events if e.event_type == EventType.LAUNCH_AGENT_WRITE]
    matching = [e for e in writes if e.data.get("path") == str(target)]
    assert len(matching) >= 1
    assert matching[0].data["program_path"] is None  # honestly incomplete, not crashed


def test_detects_a_real_plist_removal(tmp_path):
    target = tmp_path / "removeme.plist"
    with open(target, "wb") as fh:
        plistlib.dump({"Label": "x", "Program": "/bin/x"}, fh)

    events = []
    plugin = LaunchAgentPlugin(config={"watch_paths": [str(tmp_path)]}, emit=events.append, host_id="h1")
    run_thread = threading.Thread(target=plugin.run, daemon=True)
    run_thread.start()
    time.sleep(0.3)

    target.unlink()
    time.sleep(0.6)
    plugin.stop()
    run_thread.join(timeout=2)

    removes = [e for e in events if e.event_type == EventType.LAUNCH_AGENT_REMOVE]
    assert any(e.data.get("path") == str(target) for e in removes)
