"""Port scanning: many distinct destination ports from one (host, pid) in a short window.

Keyed by process, not just host: a browser legitimately opens connections
to dozens of ports (CDNs, WebSockets, ads) over a session, but rarely all
from *one* process in *one* minute the way a scanning tool's tight loop
does. Keying by pid is what keeps this from false-positiving on normal
multi-tab browsing.
"""

from __future__ import annotations

from typing import Any

from ..behavior_engine import BehaviorDetector, BehaviorMatch, WindowEntry
from ..models import Severity, ThreatCategory
from ..structured import split_host_port

_DISTINCT_PORT_THRESHOLD = 15
_EVIDENCE_LIMIT = 20


class PortScanDetector(BehaviorDetector):
    behavior_id = "BEHAVIOR-PORTSCAN-001"
    title = "Rapid connections to many distinct ports"
    category = ThreatCategory.PORT_SCANNING
    base_severity = Severity.MEDIUM
    window_seconds = 60.0
    cooldown_seconds = 300.0

    def extract_key(self, event: dict[str, Any], structured: dict[str, Any]) -> str | None:
        if event.get("source") != "network" or event.get("event_type") != "network_connection_open":
            return None
        pid = structured.get("pid")
        return f"{event.get('host', '?')}|pid={pid if pid is not None else 'unknown'}"

    def extract_value(self, event: dict[str, Any], structured: dict[str, Any]) -> Any:
        _, port = split_host_port(structured.get("remote_address"))
        return port

    def check(self, key: str, entries: list[WindowEntry]) -> BehaviorMatch | None:
        distinct_ports = {e.value for e in entries if e.value is not None}
        if len(distinct_ports) < _DISTINCT_PORT_THRESHOLD:
            return None
        description = (
            f"{len(distinct_ports)} distinct destination ports contacted by {key} "
            f"within {self.window_seconds:.0f}s — consistent with port scanning."
        )
        return BehaviorMatch(description=description, evidence_events=[e.event for e in entries[-_EVIDENCE_LIMIT:]])
