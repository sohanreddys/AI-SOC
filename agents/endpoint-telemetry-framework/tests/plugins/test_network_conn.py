from __future__ import annotations

import socket
import threading
import time

from etf.esf_client import PolyfillESFBackend
from etf.models import EventType
from etf.plugins.network_conn import NetworkConnPlugin


def test_source_matches_log_normalization_engines_registry_key():
    assert NetworkConnPlugin.manifest.source == "network_monitor"


def test_detects_a_real_loopback_tcp_connection():
    # Real local server + real client connect -- a genuine open socket,
    # not a mock.
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    port = server.getsockname()[1]

    events = []
    plugin = NetworkConnPlugin(
        config={"poll_interval_seconds": 0.1},
        emit=events.append,
        host_id="h1",
        esf_client=PolyfillESFBackend(poll_interval_seconds=0.1),
    )
    run_thread = threading.Thread(target=plugin.run, daemon=True)
    run_thread.start()
    time.sleep(0.15)  # let the baseline poll establish before connecting

    client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        client.connect(("127.0.0.1", port))
        conn, _ = server.accept()
        try:
            time.sleep(0.4)  # give the polyfill a couple of poll cycles
            plugin.stop()
            run_thread.join(timeout=2)

            opens = [e for e in events if e.event_type == EventType.NETWORK_CONNECTION_OPEN]
            matching = [e for e in opens if e.data.get("remote_address") == f"127.0.0.1:{port}"]
            assert len(matching) >= 1
            assert matching[0].source == "network_monitor"
        finally:
            conn.close()
    finally:
        client.close()
        server.close()
