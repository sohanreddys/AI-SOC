"""process_exec — wraps log-collection-engine's proven process_monitor.py
diffing logic behind the CollectorPlugin/ESFClient interfaces.

Design decision — `source = "process_monitor"`, unchanged: this is the
actual compatibility mechanism with log-normalization-engine's existing,
unmodified REGISTRY (see models.py's module docstring) — not a cosmetic
choice.

Design decision — enrichment (code signature, ppid/cmdline/username) is
fetched per-PID only for processes ESFClient's subscribe() actually
reports as changed, not polled for every running process every cycle the
way the original process_monitor.py's `process_iter(attrs=[...])` did.
`PolyfillESFBackend._poll_processes()` (see esf_client.py) already fetches
only `pid`+`create_time` for its diff — the *minimal* signal needed to
detect a change — and this plugin does the *richer* one-shot lookup only
for the (usually small) delta. Same "minimal CPU usage" requirement,
applied by fetching full attributes for the events that happened instead
of the processes that exist.

Honest limitation carried over unchanged from process_monitor.py: a
process that starts and exits faster than one poll interval is invisible
to the polyfill backend (not to a real ESF backend, which gets a kernel
callback at the instant of exec()) — documented here, not hidden.
"""

from __future__ import annotations

import psutil

from ..esf_client import ESFClient, ESFEvent, ESFEventKind, get_code_signature
from ..models import EventType, ProcessAncestor, Severity
from ..plugin_base import CollectorPlugin, PluginManifest

_MANIFEST = PluginManifest(
    name="process_exec",
    source="process_monitor",
    supported_platforms=frozenset({"darwin"}),
    requires_privilege=False,
    requires_esf=True,
    description="Process execution and termination, ESF-backed with a psutil-polling fallback.",
)


def _build_ancestry(pid: int, max_depth: int = 5) -> list[ProcessAncestor]:
    """Best-effort parent chain via psutil.Process.parents() -- a process
    can exit mid-walk (a real, expected race with short-lived processes),
    in which case the chain is simply truncated where it broke rather
    than raising. See models.py's ProcessAncestor docstring on why this
    is always Optional at the schema level."""
    ancestry: list[ProcessAncestor] = []
    try:
        proc = psutil.Process(pid)
        for parent in proc.parents():
            if len(ancestry) >= max_depth:
                break
            try:
                ancestry.append(ProcessAncestor(pid=parent.pid, name=parent.name(), exe=parent.exe()))
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                break
    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
        pass
    return ancestry


class ProcessExecPlugin(CollectorPlugin):
    manifest = _MANIFEST

    def __init__(self, config, emit, host_id: str, esf_client: ESFClient | None = None) -> None:
        super().__init__(config, emit, host_id)
        self._esf_client = esf_client or ESFClient.select_backend(
            prefer_real=bool(self.config.get("prefer_real_esf", True))
        )
        self._poll_interval = float(self.config.get("poll_interval_seconds", 2.0))
        if hasattr(self._esf_client, "_poll_interval"):
            self._esf_client._poll_interval = self._poll_interval  # PolyfillESFBackend only
        self._enrich_code_signature = bool(self.config.get("enrich_code_signature", True))
        self._enrich_ancestry = bool(self.config.get("enrich_ancestry", False))  # opt-in: extra syscalls per exec

    def run(self) -> None:
        self._esf_client.subscribe(
            {ESFEventKind.PROCESS_EXEC, ESFEventKind.PROCESS_EXIT},
            callback=self._on_esf_event,
            should_stop=lambda: self.should_stop,
        )

    def _on_esf_event(self, esf_event: ESFEvent) -> None:
        if esf_event.kind == ESFEventKind.PROCESS_EXEC:
            self._emit_exec(esf_event)
        elif esf_event.kind == ESFEventKind.PROCESS_EXIT:
            self._emit_exit(esf_event)

    def _emit_exec(self, esf_event: ESFEvent) -> None:
        pid = esf_event.pid
        data = {"pid": pid, "create_time": esf_event.extra.get("create_time")}
        code_signature = None
        ancestry = None
        try:
            proc = psutil.Process(pid)
            with proc.oneshot():
                data.update({
                    "ppid": proc.ppid(),
                    "name": proc.name(),
                    "exe": _safe(proc.exe),
                    "cmdline": _safe(proc.cmdline, default=[]),
                    "username": _safe(proc.username),
                })
            if self._enrich_code_signature and data.get("exe"):
                code_signature = get_code_signature(data["exe"])
            if self._enrich_ancestry:
                ancestry = _build_ancestry(pid) or None
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            # Real, expected race: the process already exited between the
            # ESF/polyfill signal and this enrichment lookup. The event
            # still carries pid+create_time -- an honestly incomplete
            # record, not a dropped or fabricated one.
            self.logger.debug("process %s exited before enrichment could complete", pid)

        self.emit(
            EventType.PROCESS_START, data, severity=Severity.INFO,
            code_signature=code_signature, process_ancestry=ancestry,
        )

    def _emit_exit(self, esf_event: ESFEvent) -> None:
        self.emit(
            EventType.PROCESS_STOP,
            {"pid": esf_event.pid, "create_time": esf_event.extra.get("create_time")},
            severity=Severity.INFO,
        )


def _safe(fn, default=None):
    try:
        return fn()
    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
        return default
