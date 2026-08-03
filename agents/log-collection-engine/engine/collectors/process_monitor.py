"""Process execution and termination via poll-and-diff.

Design decision — polling, not a push API: real EDR agents get process-exec
notifications for free from Apple's EndpointSecurity (ES) framework, which
delivers a kernel-level callback the instant `exec()` happens. ES requires a
com.apple.developer.endpoint-security.client entitlement that Apple grants
case-by-case to vetted vendors — it is not available to an individual
developer or a student project, regardless of code quality. Given that
constraint, poll-and-diff against `psutil` is the standard fallback used by
every non-entitled macOS monitoring tool. The honest limitation, worth
stating plainly in a report: a process that starts and exits faster than the
poll interval is invisible to this collector. At the default 2-second
interval that is a real gap for some fileless/living-off-the-land techniques
— documented here rather than hidden, with the interval exposed as config so
it can be tuned down (at a CPU cost) if the project needs to demonstrate
tighter coverage.

Design decision — `psutil.process_iter(attrs=[...])`, not
`Process(pid).name()` /`.cmdline()` /`.username()` called individually:
`process_iter` with an explicit `attrs` list makes psutil fetch all of them
in one batched pass per process using its internal cache, instead of one
syscall per attribute per process. On a box with a few hundred processes
that's the difference between a couple hundred syscalls and a couple
thousand, every single poll — this is the "high performance" requirement
applied concretely rather than just claimed.

Design decision — PID reuse is detected via `create_time`, not just PID
membership: macOS recycles PIDs. If pid 4021 exits and a new unrelated
process is assigned pid 4021 within one poll interval, comparing PID sets
alone would silently merge two different processes into one "still running"
entry. Comparing `(pid, create_time)` as the identity key catches this: a
changed `create_time` for the same PID is treated as a stop followed by a
start.
"""

from __future__ import annotations

import time
from typing import Any, NamedTuple

import psutil

from ..base_collector import BaseCollector
from ..models import EventType, Severity

_ATTRS = ["pid", "ppid", "name", "exe", "cmdline", "username", "create_time"]


class ProcSnapshot(NamedTuple):
    pid: int
    create_time: float
    info: dict[str, Any]


def diff_process_snapshots(
    previous: dict[int, ProcSnapshot], current: dict[int, ProcSnapshot]
) -> tuple[list[ProcSnapshot], list[ProcSnapshot]]:
    """Pure function, unit-tested independently of psutil/threads.

    Returns (started, stopped). A PID present in both but with a different
    create_time counts as both a stop (old identity) and a start (new one).
    """
    started: list[ProcSnapshot] = []
    stopped: list[ProcSnapshot] = []

    for pid, snap in current.items():
        prev = previous.get(pid)
        if prev is None or prev.create_time != snap.create_time:
            started.append(snap)

    for pid, snap in previous.items():
        cur = current.get(pid)
        if cur is None or cur.create_time != snap.create_time:
            stopped.append(snap)

    return started, stopped


class ProcessMonitorCollector(BaseCollector):
    name = "process_monitor"
    source = "process_monitor"

    def run(self) -> None:
        poll_interval = float(self.config.get("poll_interval_seconds", 2.0))
        previous: dict[int, ProcSnapshot] = self._snapshot()

        # The first snapshot establishes the baseline; emitting every
        # already-running process as a "start" event would flood the queue
        # on every restart without representing anything new.
        while not self.should_stop:
            time.sleep(poll_interval)
            if self.should_stop:
                break
            current = self._snapshot()
            started, stopped = diff_process_snapshots(previous, current)
            for snap in started:
                self._emit_process_event(EventType.PROCESS_START, snap)
            for snap in stopped:
                self._emit_process_event(EventType.PROCESS_STOP, snap)
            previous = current

    def _snapshot(self) -> dict[int, ProcSnapshot]:
        snapshot: dict[int, ProcSnapshot] = {}
        # ad_value=None: on AccessDenied for a given attribute (common for
        # root-owned processes when this collector runs unprivileged),
        # psutil.process_iter would otherwise stash the exception *object*
        # itself as the field's value. Forcing it to None keeps every field
        # a plain JSON-serializable value instead of silently corrupting it.
        for proc in psutil.process_iter(attrs=_ATTRS, ad_value=None):
            info = proc.info
            pid = info.get("pid")
            create_time = info.get("create_time")
            if pid is None or create_time is None:
                continue
            snapshot[pid] = ProcSnapshot(pid=pid, create_time=create_time, info=info)
        return snapshot

    def _emit_process_event(self, event_type: EventType, snap: ProcSnapshot) -> None:
        info = snap.info
        self.emit(
            event_type,
            {
                "pid": info.get("pid"),
                "ppid": info.get("ppid"),
                "name": info.get("name"),
                "exe": info.get("exe"),
                "cmdline": info.get("cmdline"),
                "username": info.get("username"),
                "create_time": info.get("create_time"),
            },
            severity=Severity.INFO,
        )
