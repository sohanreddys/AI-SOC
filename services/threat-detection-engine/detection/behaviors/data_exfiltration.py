"""Data exfiltration: cumulative outbound bytes to one destination, over time.

Sourced from Zeek's `conn.log`, not `network`/psutil: Zeek's connection
tracker already aggregates `orig_bytes` (bytes sent by the originator) per
connection at write time, which is exactly the number this detector needs.
Reconstructing per-connection byte totals from raw packet summaries
(`wireshark`/tshark) would mean this detector re-implementing TCP stream
reassembly — Zeek already did that work; use it.
"""

from __future__ import annotations

from typing import Any

from ..behavior_engine import BehaviorDetector, BehaviorMatch, WindowEntry
from ..models import Severity, ThreatCategory
from ..structured import zeek_conn_tuple

_BYTES_THRESHOLD = 20 * 1024 * 1024  # 20 MB
_EVIDENCE_LIMIT = 20


class DataExfiltrationDetector(BehaviorDetector):
    behavior_id = "BEHAVIOR-EXFIL-001"
    title = "Large outbound data transfer to a single destination"
    category = ThreatCategory.DATA_EXFILTRATION
    base_severity = Severity.MEDIUM
    window_seconds = 300.0
    cooldown_seconds = 600.0

    def extract_key(self, event: dict[str, Any], structured: dict[str, Any]) -> str | None:
        if event.get("event_type") != "zeek_conn":
            return None
        _, _, resp_h, _ = zeek_conn_tuple(structured)
        if resp_h == "?":
            return None
        return f"{event.get('host', '?')}|{resp_h}"

    def extract_value(self, event: dict[str, Any], structured: dict[str, Any]) -> Any:
        try:
            return float(structured.get("orig_bytes") or 0)
        except (TypeError, ValueError):
            return 0.0

    def check(self, key: str, entries: list[WindowEntry]) -> BehaviorMatch | None:
        total_bytes = sum(e.value or 0 for e in entries)
        if total_bytes < _BYTES_THRESHOLD:
            return None
        destination = key.split("|", 1)[-1]
        megabytes = total_bytes / (1024 * 1024)
        description = (
            f"{megabytes:.1f} MB transferred to {destination} within {self.window_seconds:.0f}s "
            "— possible data exfiltration."
        )
        return BehaviorMatch(description=description, evidence_events=[e.event for e in entries[-_EVIDENCE_LIMIT:]])
