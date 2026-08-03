"""ESFClient — real tests against the actual PolyfillESFBackend (real
psutil polling of this very test process) and RealESFBackend's honest
unavailability, not mocks standing in for either.
"""

from __future__ import annotations

import subprocess
import threading
import time

import pytest

from etf.esf_client import (
    DEFAULT_HELPER_PATH,
    ESFClient,
    ESFEvent,
    ESFEventKind,
    PolyfillESFBackend,
    RealESFBackend,
    get_code_signature,
)
from etf.plugin_base import PluginError


def test_polyfill_backend_is_always_available():
    assert PolyfillESFBackend.available() is True


def test_real_backend_is_not_available_in_this_environment():
    # Honest per ARCHITECTURE.md §4: no signed helper/entitlement here.
    assert not DEFAULT_HELPER_PATH.exists()
    assert RealESFBackend.available() is False


def test_real_backend_subscribe_raises_instead_of_silently_no_oping():
    backend = RealESFBackend()
    with pytest.raises(PluginError, match="helper binary"):
        backend.subscribe({ESFEventKind.PROCESS_EXEC}, callback=lambda e: None, should_stop=lambda: True)


def test_select_backend_falls_back_to_polyfill():
    backend = ESFClient.select_backend()
    assert isinstance(backend, PolyfillESFBackend)
    assert backend.backend_name == "polyfill"


def test_polyfill_detects_a_real_new_process_start():
    events: list[ESFEvent] = []
    backend = PolyfillESFBackend(poll_interval_seconds=0.1)
    stop = threading.Event()

    sub_thread = threading.Thread(
        target=backend.subscribe,
        args=({ESFEventKind.PROCESS_EXEC}, events.append, stop.is_set),
        daemon=True,
    )
    sub_thread.start()
    time.sleep(0.15)  # let the first poll baseline establish

    proc = subprocess.Popen(["/bin/sleep", "2"])
    try:
        time.sleep(0.4)  # give the polyfill at least a couple of poll cycles
        stop.set()
        sub_thread.join(timeout=2)

        exec_pids = {e.pid for e in events if e.kind == ESFEventKind.PROCESS_EXEC}
        assert proc.pid in exec_pids
    finally:
        proc.terminate()
        proc.wait(timeout=2)


def test_polyfill_detects_a_real_process_exit():
    events: list[ESFEvent] = []
    backend = PolyfillESFBackend(poll_interval_seconds=0.1)
    stop = threading.Event()

    proc = subprocess.Popen(["/bin/sleep", "0.3"])
    sub_thread = threading.Thread(
        target=backend.subscribe,
        args=({ESFEventKind.PROCESS_EXEC, ESFEventKind.PROCESS_EXIT}, events.append, stop.is_set),
        daemon=True,
    )
    sub_thread.start()
    proc.wait(timeout=3)  # real process exit
    time.sleep(0.3)  # let the polyfill notice
    stop.set()
    sub_thread.join(timeout=2)

    exit_pids = {e.pid for e in events if e.kind == ESFEventKind.PROCESS_EXIT}
    assert proc.pid in exit_pids


def test_polyfill_does_not_flood_exec_events_for_already_running_processes():
    # Regression guard for a real bug caught by live testing (not a
    # hypothetical): the first draft of PolyfillESFBackend started
    # known_pids as {} *inside* the poll loop, so its very first
    # iteration treated every already-running process on the host as
    # "just started." On this dev machine (~770 processes) that meant
    # ~770 spurious PROCESS_EXEC callbacks on startup -- which, chained
    # through process_exec.py's code-signature enrichment (a real
    # `codesign` subprocess per event), triggered a genuine cascade of
    # hundreds more spurious process-start detections from the codesign
    # calls themselves. The fix: establish a baseline snapshot *before*
    # the loop starts (mirroring process_monitor.py's own explicit
    # design), so only genuinely new processes after subscribe() begins
    # are ever reported.
    events: list[ESFEvent] = []
    backend = PolyfillESFBackend(poll_interval_seconds=0.1)
    stop = threading.Event()

    sub_thread = threading.Thread(
        target=backend.subscribe,
        args=({ESFEventKind.PROCESS_EXEC}, events.append, stop.is_set),
        daemon=True,
    )
    sub_thread.start()
    time.sleep(0.35)  # several poll cycles, with no new process spawned
    stop.set()
    sub_thread.join(timeout=2)

    # A quiet host should report at most a handful of genuinely new
    # processes during this window (real background churn is possible,
    # hundreds is not) -- this is the concrete, measurable version of
    # "no flood on startup."
    assert len(events) < 50, f"expected no flood, got {len(events)} PROCESS_EXEC events"


def test_polyfill_ignores_kinds_not_subscribed_to():
    events: list[ESFEvent] = []
    backend = PolyfillESFBackend(poll_interval_seconds=0.1)
    stop = threading.Event()

    sub_thread = threading.Thread(
        target=backend.subscribe,
        args=(set(), events.append, stop.is_set),  # subscribe to nothing
        daemon=True,
    )
    sub_thread.start()
    time.sleep(0.3)
    stop.set()
    sub_thread.join(timeout=2)

    assert events == []


def test_get_code_signature_on_a_real_apple_signed_binary():
    # /bin/ls is Apple-signed on every real macOS host this runs on.
    sig = get_code_signature("/bin/ls")
    assert sig.signed is True


def test_get_code_signature_on_a_nonexistent_path_is_honestly_unsigned():
    sig = get_code_signature("/no/such/executable/at/all")
    assert sig.signed is False
    assert sig.team_id is None
