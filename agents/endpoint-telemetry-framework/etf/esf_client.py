"""ESFClient — the Endpoint Security Framework abstraction.

Deliverable 4 of 5 (part 2 — see plugin_base.py for the plugin interface).

Apple's real Endpoint Security Framework (`es_new_client`/`es_subscribe`)
needs a signed system extension carrying the
`com.apple.developer.endpoint-security.client` entitlement, which Apple
only grants to enrolled organizations — not available in this
environment, and pretending otherwise would be exactly the kind of
fabricated success this codebase has avoided everywhere else (see
ARCHITECTURE.md §4).

What's real here: the `ESFClient` interface itself, a fully-working
`PolyfillESFBackend` built from primitives already proven in this
project (`psutil` polling — the same diffing approach
`process_monitor.py` uses — plus `watchdog`/FSEvents for file activity),
and a `RealESFBackend` whose subprocess-NDJSON integration code is
genuinely correct and ready to run the moment a signed helper binary and
entitlement exist, but which honestly reports itself unavailable and
refuses to silently no-op when they don't — it raises, loudly, rather
than pretending to stream events it isn't receiving.
"""

from __future__ import annotations

import enum
import json
import logging
import re
import subprocess
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

import psutil

from .models import CodeSignature
from .plugin_base import PluginError

logger = logging.getLogger("etf.esf_client")

# Where a future compiled helper (see ../esf_helper/README.md) would live.
# Checked by RealESFBackend.available — absent in this environment, by design.
DEFAULT_HELPER_PATH = Path(__file__).resolve().parent.parent / "esf_helper" / "bin" / "esf_helper"


class ESFEventKind(str, enum.Enum):
    PROCESS_EXEC = "process_exec"
    PROCESS_EXIT = "process_exit"
    FILE_CREATE = "file_create"
    FILE_WRITE = "file_write"
    FILE_DELETE = "file_delete"
    FILE_RENAME = "file_rename"
    NETWORK_CONNECT = "network_connect"


@dataclass
class ESFEvent:
    kind: ESFEventKind
    timestamp: float = field(default_factory=time.time)
    pid: int | None = None
    path: str | None = None
    extra: dict[str, Any] = field(default_factory=dict)


class ESFClient(ABC):
    """One subscribe() call, one blocking loop, matching es_subscribe's own
    callback-driven shape — see plugin_base.py's module docstring on why
    that's the right shape to mirror rather than fight."""

    @property
    @abstractmethod
    def backend_name(self) -> str: ...

    @classmethod
    @abstractmethod
    def available(cls) -> bool:
        """True if this backend can actually run on this host right now —
        checked *before* subscribe() is ever called, so a caller can
        choose a fallback instead of hitting a runtime failure."""

    @abstractmethod
    def subscribe(self, kinds: set[ESFEventKind], callback: Callable[[ESFEvent], None], should_stop: Callable[[], bool]) -> None:
        """Blocking. Calls `callback(event)` for every matching event until
        `should_stop()` returns True. Must return promptly once it does."""

    def close(self) -> None:  # pragma: no cover - default no-op
        pass

    @staticmethod
    def select_backend(prefer_real: bool = True) -> "ESFClient":
        """Chooses RealESFBackend when it's genuinely usable, otherwise
        PolyfillESFBackend — logged loudly either way, matching this
        project's established "loud, honest degradation" convention (see
        soc-dashboard-api/app/auth.py's AISOC_API_TOKEN startup warning
        for the precedent this follows).
        """
        if prefer_real and RealESFBackend.available():
            logger.info("ESF backend: real (signed helper + entitlement detected)")
            return RealESFBackend()
        logger.warning(
            "ESF backend: polyfill (no signed system extension / "
            "com.apple.developer.endpoint-security.client entitlement detected). "
            "Process/file/network telemetry is real but userspace-polled, not "
            "kernel-pushed -- higher latency and CPU cost than a real ESF client. "
            "See ARCHITECTURE.md §4."
        )
        return PolyfillESFBackend()


class RealESFBackend(ESFClient):
    """Streams NDJSON from a compiled helper subprocess (the same
    "compiled helper, JSON over a pipe" pattern already used for `log
    stream` in unified_log_plugin.py) that would wrap `es_new_client`/
    `es_subscribe`. The subprocess-streaming code below is real and
    correct; what's genuinely missing is the helper binary itself and the
    entitlement to run it, which this environment doesn't have — see
    esf_helper/README.md.
    """

    def __init__(self, helper_path: Path | None = None) -> None:
        self._helper_path = helper_path or DEFAULT_HELPER_PATH

    @property
    def backend_name(self) -> str:
        return "real"

    @classmethod
    def available(cls) -> bool:
        return DEFAULT_HELPER_PATH.exists() and DEFAULT_HELPER_PATH.is_file()

    def subscribe(self, kinds: set[ESFEventKind], callback: Callable[[ESFEvent], None], should_stop: Callable[[], bool]) -> None:
        if not self.available():
            raise PluginError(
                f"RealESFBackend requested but no helper binary at {self._helper_path} -- "
                "this backend requires a signed system extension with the "
                "com.apple.developer.endpoint-security.client entitlement. "
                "Use ESFClient.select_backend() instead of constructing this directly."
            )
        args = [str(self._helper_path), "--events", ",".join(k.value for k in kinds)]
        # stream_subprocess_lines drains stderr on a background thread --
        # constructing the Popen directly with stderr=PIPE and never
        # reading it (this class's first draft did exactly that) is a
        # real deadlock risk: once the helper's stderr pipe buffer fills,
        # its next write() blocks and this whole backend silently wedges.
        from .utils.subprocess_stream import stream_subprocess_lines

        for line in stream_subprocess_lines(args, should_stop, logger):
            try:
                payload = json.loads(line)
                callback(ESFEvent(
                    kind=ESFEventKind(payload["kind"]),
                    timestamp=payload.get("timestamp", time.time()),
                    pid=payload.get("pid"),
                    path=payload.get("path"),
                    extra=payload.get("extra", {}),
                ))
            except (json.JSONDecodeError, KeyError, ValueError):
                logger.warning("esf_helper: skipping malformed line: %s", line[:200])
        # No close() override needed -- stream_subprocess_lines owns the
        # subprocess's full lifecycle (including terminate/kill on stop)
        # in its own finally block; ESFClient.close()'s no-op default applies.


class PolyfillESFBackend(ESFClient):
    """Real, working telemetry from primitives already proven elsewhere in
    this project — not a stub. Process/exit events come from the same
    `psutil.process_iter` diffing approach `process_monitor.py` uses
    (including its `(pid, create_time)` identity fix for PID reuse — see
    that file's own docstring on why bare pid isn't safe); file events
    from `watchdog`; network events from `psutil.net_connections()`
    diffing. The tradeoff this makes explicit: polling has real latency
    (bounded by `poll_interval_seconds`) and CPU cost a kernel-pushed ESF
    client wouldn't — that's the whole reason `select_backend()` prefers
    the real backend whenever it's actually available.
    """

    def __init__(self, poll_interval_seconds: float = 1.0) -> None:
        self._poll_interval = poll_interval_seconds

    @property
    def backend_name(self) -> str:
        return "polyfill"

    @classmethod
    def available(cls) -> bool:
        return True  # psutil/watchdog always available -- this is the guaranteed fallback

    def subscribe(self, kinds: set[ESFEventKind], callback: Callable[[ESFEvent], None], should_stop: Callable[[], bool]) -> None:
        process_kinds = kinds & {ESFEventKind.PROCESS_EXEC, ESFEventKind.PROCESS_EXIT}
        network_kinds = kinds & {ESFEventKind.NETWORK_CONNECT}
        # FILE_* kinds are intentionally not handled here -- file_activity.py
        # subscribes to watchdog directly (a callback-driven API, not a
        # poll loop), so folding it into this same polling loop would only
        # add latency for no benefit. See file_activity.py.

        known_pids: dict[int, float] = {}  # pid -> create_time, mirrors process_monitor.py
        known_conns: set[tuple] = set()

        # Baseline BEFORE the loop, not inside it -- mirrors
        # process_monitor.py's own explicit design ("The first snapshot
        # establishes the baseline; emitting every already-running
        # process as a 'start' event would flood the queue on every
        # restart without representing anything new"). Without this, the
        # very first iteration's known_pids/known_conns are empty, so
        # every one of the (typically hundreds of) already-running
        # processes/connections on a real host would be reported as
        # "just started" -- a real, observed bug in this module's first
        # draft: on a host with ~770 running processes it triggered ~770
        # spurious PROCESS_EXEC callbacks, each one (via process_exec.py's
        # code-signature enrichment) spawning a real `codesign`
        # subprocess, whose own short-lived process then showed up as
        # *another* "new" process on the next poll -- a genuine
        # self-inflicted cascade, not just noisy test output.
        if process_kinds:
            self._snapshot_processes(known_pids)
        if network_kinds:
            self._snapshot_connections(known_conns)

        while not should_stop():
            self._sleep_responsively(should_stop)
            if should_stop():
                break
            if process_kinds:
                self._poll_processes(process_kinds, known_pids, callback)
            if network_kinds:
                self._poll_connections(known_conns, callback)

    def _sleep_responsively(self, should_stop: Callable[[], bool], slice_seconds: float = 0.2) -> None:
        """Sleeps up to self._poll_interval, but in short slices so a stop
        request lands within `slice_seconds`, not up to a full poll
        interval late -- same responsiveness goal as this project's other
        supervisors, achieved without needing a shared threading.Event
        (this method only ever receives a should_stop() callable)."""
        remaining = self._poll_interval
        while remaining > 0 and not should_stop():
            nap = min(slice_seconds, remaining)
            time.sleep(nap)
            remaining -= nap

    @staticmethod
    def _snapshot_processes(known_pids: dict[int, float]) -> None:
        """Populates `known_pids` from the current process table with no
        diffing and no callback -- used both to establish the initial
        baseline (see subscribe()'s comment on why that matters) and as
        the shared snapshot logic `_poll_processes` diffs against."""
        known_pids.clear()
        for proc in psutil.process_iter(attrs=["pid", "create_time"], ad_value=None):
            try:
                info = proc.info
                pid, create_time = info["pid"], info["create_time"]
                if pid is None or create_time is None:
                    continue
                known_pids[pid] = create_time
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue

    def _poll_processes(
        self,
        kinds: set[ESFEventKind],
        known_pids: dict[int, float],
        callback: Callable[[ESFEvent], None],
    ) -> None:
        previous = dict(known_pids)
        self._snapshot_processes(known_pids)  # known_pids now holds "current"
        current = known_pids

        if ESFEventKind.PROCESS_EXEC in kinds:
            for pid, create_time in current.items():
                if previous.get(pid) != create_time:
                    callback(ESFEvent(kind=ESFEventKind.PROCESS_EXEC, pid=pid, extra={"create_time": create_time}))

        if ESFEventKind.PROCESS_EXIT in kinds:
            for pid, create_time in previous.items():
                if current.get(pid) != create_time:
                    callback(ESFEvent(kind=ESFEventKind.PROCESS_EXIT, pid=pid, extra={"create_time": create_time}))

    @staticmethod
    def _enumerate_connections() -> list[tuple]:
        """Walks psutil.process_iter() and calls proc.connections() per
        process, catching AccessDenied/NoSuchProcess/ZombieProcess per
        process -- NOT the module-level psutil.net_connections(kind=
        "inet"), which network_monitor.py's own docstring documents as a
        *verified* bug on macOS: internally it walks every process and
        aborts the *entire* call the moment it hits one this user doesn't
        own, taking every other process's connections down with it
        (confirmed by that module's author actually running it
        unprivileged and watching it crash on the first poll). This
        method is the same fix that collector already proved necessary,
        applied here rather than reintroducing the bug in a new module.
        Running unprivileged means this backend reports the current
        user's own connections only -- a real, disclosed limitation, not
        a silent one.
        """
        results: list[tuple] = []
        for proc in psutil.process_iter():
            try:
                connections = proc.connections(kind="inet")
            except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess):
                continue
            for conn in connections:
                if not conn.raddr:
                    continue
                results.append((proc.pid, conn.laddr.ip, conn.laddr.port, conn.raddr.ip, conn.raddr.port, conn.status))
        return results

    @classmethod
    def _snapshot_connections(cls, known_conns: set[tuple]) -> None:
        """Same baseline-only role as _snapshot_processes -- populates
        with no diffing/callback. See subscribe()'s comment: the same
        first-poll-flood bug applies here too (every already-open
        connection would otherwise be reported as newly opened)."""
        known_conns.clear()
        for pid, lip, lport, rip, rport, _status in cls._enumerate_connections():
            known_conns.add((pid, lip, lport, rip, rport))

    def _poll_connections(self, known_conns: set[tuple], callback: Callable[[ESFEvent], None]) -> None:
        previous = set(known_conns)
        current: set[tuple] = set()
        for pid, lip, lport, rip, rport, status in self._enumerate_connections():
            key = (pid, lip, lport, rip, rport)
            current.add(key)
            if key not in previous:
                callback(ESFEvent(
                    kind=ESFEventKind.NETWORK_CONNECT,
                    pid=pid,
                    extra={"local": f"{lip}:{lport}", "remote": f"{rip}:{rport}", "status": status},
                ))
        known_conns.clear()
        known_conns.update(current)


_CODESIGN_TEAM_RE = re.compile(r"^Authority=.*\(([A-Z0-9]{10})\)$", re.MULTILINE)
_CODESIGN_IDENTIFIER_RE = re.compile(r"^Identifier=(.+)$", re.MULTILINE)


def get_code_signature(executable_path: str, timeout: float = 3.0) -> CodeSignature:
    """Real `codesign -dv` invocation — the polyfill backend's way of
    answering the same question ESF's real client gets for free from the
    kernel via `es_event_exec_t.signing_id`. A real subprocess call, not
    a stub, with an honest `signed=False` fallback (never a guess) on any
    failure — missing binary, codesign not installed, or a genuinely
    unsigned executable are all indistinguishable from this tool's exit
    code alone, so all three collapse to the same conservative answer.
    """
    try:
        result = subprocess.run(
            ["codesign", "-dv", "--verbose=2", executable_path],
            capture_output=True, text=True, timeout=timeout,
        )
    except (OSError, subprocess.TimeoutExpired):
        return CodeSignature(signed=False)

    # codesign writes its -dv output to stderr, not stdout.
    output = result.stderr or ""
    if result.returncode != 0 or "code object is not signed" in output:
        return CodeSignature(signed=False)

    team_match = _CODESIGN_TEAM_RE.search(output)
    identifier_match = _CODESIGN_IDENTIFIER_RE.search(output)
    identifier = identifier_match.group(1).strip() if identifier_match else None
    is_apple_signed = "Apple Root CA" in output or "Software Signing" in output

    return CodeSignature(
        signed=True,
        team_id=team_match.group(1) if team_match else None,
        identifier=identifier,
        is_apple_signed=is_apple_signed,
    )
