from __future__ import annotations

import subprocess
import threading
import time

from etf.esf_client import PolyfillESFBackend
from etf.models import EventType
from etf.plugins.process_exec import ProcessExecPlugin


def test_source_matches_log_normalization_engines_registry_key():
    assert ProcessExecPlugin.manifest.source == "process_monitor"


def test_detects_a_real_process_start_with_enriched_data():
    events = []
    plugin = ProcessExecPlugin(
        config={"poll_interval_seconds": 0.1, "enrich_code_signature": True},
        emit=events.append,
        host_id="h1",
        esf_client=PolyfillESFBackend(poll_interval_seconds=0.1),
    )
    run_thread = threading.Thread(target=plugin.run, daemon=True)
    run_thread.start()
    time.sleep(0.15)  # let the first poll establish its baseline

    # Long-lived enough to survive at least one full poll interval --
    # /bin/echo exits before a single 0.1s poll can ever observe it,
    # which is the documented, honest limitation of poll-based detection
    # (see process_exec.py's module docstring), not something to test past.
    proc = subprocess.Popen(["/bin/sleep", "0.6"])
    try:
        time.sleep(0.3)  # give the polyfill at least two poll cycles to notice the start
        plugin.stop()
        run_thread.join(timeout=2)

        starts = [e for e in events if e.event_type == EventType.PROCESS_START]
        matching = [e for e in starts if e.data.get("pid") == proc.pid]
        assert len(matching) == 1
        event = matching[0]
        assert event.source == "process_monitor"
        # /bin/sleep is Apple-signed -- confirms code_signature enrichment ran for real.
        assert event.code_signature is not None
        assert event.code_signature.signed is True
    finally:
        proc.terminate()
        proc.wait(timeout=2)


def test_detects_a_real_process_exit():
    events = []
    plugin = ProcessExecPlugin(
        config={"poll_interval_seconds": 0.1},
        emit=events.append,
        host_id="h1",
        esf_client=PolyfillESFBackend(poll_interval_seconds=0.1),
    )
    run_thread = threading.Thread(target=plugin.run, daemon=True)
    run_thread.start()
    time.sleep(0.15)  # let the first poll establish its baseline BEFORE the subprocess exists

    proc = subprocess.Popen(["/bin/sleep", "0.2"])
    proc.wait(timeout=3)   # real process exit
    time.sleep(0.3)        # give the polyfill a cycle to notice it's gone
    plugin.stop()
    run_thread.join(timeout=2)

    stops = [e for e in events if e.event_type == EventType.PROCESS_STOP]
    assert any(e.data.get("pid") == proc.pid for e in stops)


def test_gracefully_handles_a_process_that_exits_before_enrichment():
    # A pid the ESF layer reports but psutil.Process(pid) can no longer
    # find (already exited) must not crash the plugin -- just emit a
    # partial record.
    events = []
    plugin = ProcessExecPlugin(config={}, emit=events.append, host_id="h1", esf_client=PolyfillESFBackend())
    from etf.esf_client import ESFEvent, ESFEventKind

    plugin._on_esf_event(ESFEvent(kind=ESFEventKind.PROCESS_EXEC, pid=999999999, extra={"create_time": 0}))
    assert len(events) == 1
    assert events[0].data["pid"] == 999999999
    assert events[0].code_signature is None
