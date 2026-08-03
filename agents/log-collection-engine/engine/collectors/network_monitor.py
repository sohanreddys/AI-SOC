"""Socket-level connection tracking via poll-and-diff (psutil).

This is deliberately the lightweight complement to `packet_capture.py`, not
a replacement for it: `psutil.net_connections()` reads the kernel's socket
table (like `lsof -i` / `netstat`) — it tells you *which process has which
socket open, in what state*, with essentially zero overhead, but it cannot
see packet contents or anything below the socket layer. `tshark` sees every
packet on the wire (including traffic from processes/hosts psutil can't
attribute) but at real CPU/storage cost. Running both means cheap
process-to-connection attribution all the time, and full packet detail
where it's actually needed.

Design decision — same poll-and-diff pattern and same PID-reuse caveat as
`process_monitor.py`, so the two collectors are conceptually identical: the
identity key here is the 4-tuple (pid, laddr, raddr, status) rather than
just pid, since one process legitimately holds many concurrent connections
simultaneously and each is an independent fact worth its own event.

Requires / correctness note verified against real behavior, not assumed: on
macOS, the module-level `psutil.net_connections()` does *not* degrade
gracefully when unprivileged — internally it walks every process on the box
and calls the per-process connections syscall for each one, and the moment
it hits a process it doesn't own it raises `psutil.AccessDenied` and aborts
the whole call, taking every process's connections down with it (confirmed
by running this collector unprivileged: it crashed on the very first poll).
The fix is to walk `psutil.process_iter()` ourselves and catch
`AccessDenied`/`NoSuchProcess` *per process*, so one inaccessible process
(anything not owned by this user) is silently skipped instead of blowing up
the entire snapshot. Running as root removes the gap entirely; running
unprivileged means this collector reports connections for the current
user's own processes only — a real, disclosed limitation, not a silent one.
"""

from __future__ import annotations

import time
from typing import NamedTuple

import psutil

from ..base_collector import BaseCollector
from ..models import EventType, Severity


class ConnKey(NamedTuple):
    pid: int | None
    laddr: str
    raddr: str
    status: str


def diff_connections(
    previous: set[ConnKey], current: set[ConnKey]
) -> tuple[list[ConnKey], list[ConnKey]]:
    """Pure function, unit-tested independently of psutil/threads."""
    opened = list(current - previous)
    closed = list(previous - current)
    return opened, closed


def _addr_to_str(addr) -> str:
    if not addr:
        return ""
    return f"{addr.ip}:{addr.port}"


class NetworkMonitorCollector(BaseCollector):
    name = "network_monitor"
    source = "network_monitor"

    def run(self) -> None:
        poll_interval = float(self.config.get("poll_interval_seconds", 2.0))
        previous = self._snapshot()

        while not self.should_stop:
            time.sleep(poll_interval)
            if self.should_stop:
                break
            current = self._snapshot()
            opened, closed = diff_connections(previous, current)
            for key in opened:
                self._emit_conn_event(EventType.NETWORK_CONNECTION_OPEN, key)
            for key in closed:
                self._emit_conn_event(EventType.NETWORK_CONNECTION_CLOSE, key)
            previous = current

    def _snapshot(self) -> set[ConnKey]:
        snapshot: set[ConnKey] = set()
        for proc in psutil.process_iter():
            try:
                connections = proc.connections(kind="inet")
            except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess):
                # Not ours to inspect (AccessDenied) or it exited mid-scan
                # (NoSuchProcess/ZombieProcess) — both are expected and
                # routine on every poll, not failures worth logging.
                continue
            for conn in connections:
                snapshot.add(
                    ConnKey(
                        pid=proc.pid,
                        laddr=_addr_to_str(conn.laddr),
                        raddr=_addr_to_str(conn.raddr),
                        status=conn.status,
                    )
                )
        return snapshot

    def _emit_conn_event(self, event_type: EventType, key: ConnKey) -> None:
        self.emit(
            event_type,
            {
                "pid": key.pid,
                "local_address": key.laddr,
                "remote_address": key.raddr,
                "status": key.status,
            },
            severity=Severity.INFO,
        )
