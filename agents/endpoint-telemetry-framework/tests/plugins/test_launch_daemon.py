from __future__ import annotations

import plistlib
import threading
import time

from etf.models import EventType
from etf.plugins.launch_daemon import LaunchDaemonPlugin


def test_source_and_manifest_requires_privilege():
    assert LaunchDaemonPlugin.manifest.source == "launch_daemon"
    assert LaunchDaemonPlugin.manifest.requires_privilege is True


def test_detects_a_real_plist_write(tmp_path):
    events = []
    plugin = LaunchDaemonPlugin(config={"watch_paths": [str(tmp_path)]}, emit=events.append, host_id="h1")
    run_thread = threading.Thread(target=plugin.run, daemon=True)
    run_thread.start()
    time.sleep(0.3)

    target = tmp_path / "com.evil.daemon.plist"
    with open(target, "wb") as fh:
        plistlib.dump({"Label": "com.evil.daemon", "ProgramArguments": ["/tmp/evil_daemon"]}, fh)
    time.sleep(0.6)
    plugin.stop()
    run_thread.join(timeout=2)

    writes = [e for e in events if e.event_type == EventType.LAUNCH_DAEMON_WRITE]
    matching = [e for e in writes if e.data.get("path") == str(target)]
    assert len(matching) >= 1
    assert matching[0].data["program_path"] == "/tmp/evil_daemon"
    assert matching[0].source == "launch_daemon"
