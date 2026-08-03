"""DNS tunneling: the volumetric half — see rules/dns_tunneling.py for the
single-query shape half and why the two are split.

Keyed by parent domain (last two labels), not full query string: a
tunneling channel sends many different, unique-looking subdomains of the
*same* parent domain (that's how it encodes a data stream into DNS
lookups) — grouping by the full query would never accumulate a count above
1 per key, missing the pattern entirely.
"""

from __future__ import annotations

from typing import Any

from ..behavior_engine import BehaviorDetector, BehaviorMatch, WindowEntry
from ..models import Severity, ThreatCategory

_QUERY_COUNT_THRESHOLD = 30
_EVIDENCE_LIMIT = 20


def _parent_domain(query: str) -> str:
    labels = query.rstrip(".").split(".")
    return ".".join(labels[-2:]) if len(labels) >= 2 else query


class DnsTunnelingVolumeDetector(BehaviorDetector):
    behavior_id = "BEHAVIOR-DNSTUNNEL-001"
    title = "High-volume DNS queries to one domain"
    category = ThreatCategory.DNS_TUNNELING
    base_severity = Severity.MEDIUM
    window_seconds = 60.0
    cooldown_seconds = 300.0

    def extract_key(self, event: dict[str, Any], structured: dict[str, Any]) -> str | None:
        if event.get("event_type") != "zeek_dns":
            return None
        query = structured.get("query") or ""
        if not query:
            return None
        return f"{event.get('host', '?')}|{_parent_domain(query)}"

    def extract_value(self, event: dict[str, Any], structured: dict[str, Any]) -> Any:
        return structured.get("query")

    def check(self, key: str, entries: list[WindowEntry]) -> BehaviorMatch | None:
        if len(entries) < _QUERY_COUNT_THRESHOLD:
            return None
        distinct_queries = len({e.value for e in entries if e.value})
        domain = key.split("|", 1)[-1]
        description = (
            f"{len(entries)} DNS queries ({distinct_queries} distinct subdomains) to {domain} "
            f"within {self.window_seconds:.0f}s — consistent with DNS tunneling."
        )
        return BehaviorMatch(description=description, evidence_events=[e.event for e in entries[-_EVIDENCE_LIMIT:]])
