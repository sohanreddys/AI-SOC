"""network_conn — wraps log-collection-engine's proven network_monitor.py
poll-and-diff logic behind CollectorPlugin/ESFClient.

Design decision — `source = "network_monitor"`, unchanged: same wire-
compatibility mechanism as process_exec.py (see models.py's docstring).

Design decision — ESF-backed: routed through ESFClient.select_backend(),
exactly like process_exec.py, so the day a real ESF entitlement exists
this plugin gets kernel-pushed connection events for free with zero code
changes. The polyfill backend's connection enumeration
(esf_client.py's _enumerate_connections()) already carries forward the
real, verified per-process-walk fix network_monitor.py's own docstring
documents (the module-level psutil.net_connections() call crashes
entirely on the first AccessDenied when unprivileged) -- see that
function's docstring for the full story.
"""

from __future__ import annotations

from ..esf_client import ESFClient, ESFEvent, ESFEventKind
from ..models import EventType, Severity
from ..plugin_base import CollectorPlugin, PluginManifest

_MANIFEST = PluginManifest(
    name="network_conn",
    source="network_monitor",
    supported_platforms=frozenset({"darwin"}),
    requires_privilege=False,
    requires_esf=True,
    description="Socket-level connection open events, ESF-backed with a psutil-polling fallback.",
)


class NetworkConnPlugin(CollectorPlugin):
    manifest = _MANIFEST

    def __init__(self, config, emit, host_id: str, esf_client: ESFClient | None = None) -> None:
        super().__init__(config, emit, host_id)
        self._esf_client = esf_client or ESFClient.select_backend(
            prefer_real=bool(self.config.get("prefer_real_esf", True))
        )
        poll_interval = float(self.config.get("poll_interval_seconds", 2.0))
        if hasattr(self._esf_client, "_poll_interval"):
            self._esf_client._poll_interval = poll_interval  # PolyfillESFBackend only

    def run(self) -> None:
        self._esf_client.subscribe(
            {ESFEventKind.NETWORK_CONNECT},
            callback=self._on_esf_event,
            should_stop=lambda: self.should_stop,
        )

    def _on_esf_event(self, esf_event: ESFEvent) -> None:
        self.emit(
            EventType.NETWORK_CONNECTION_OPEN,
            {
                "pid": esf_event.pid,
                "local_address": esf_event.extra.get("local"),
                "remote_address": esf_event.extra.get("remote"),
                "status": esf_event.extra.get("status"),
            },
            severity=Severity.INFO,
        )
