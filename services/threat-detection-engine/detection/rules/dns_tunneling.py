"""DNS tunneling: the single-query shape check.

This is the weak half of DNS tunneling detection on purpose — a lone
oddly-shaped query (long, high-entropy, deeply nested subdomains — the
shape DNS tunneling tools produce because they encode payload data into
labels) is a real but low-confidence tell by itself; plenty of legitimate
things look like this once (CDN cache-busting hostnames, some enterprise
MDM check-ins). The volumetric half — many such queries to the same domain
in a short window, which is what actually distinguishes tunneling from a
one-off — lives in `behaviors/dns_tunneling.py` and is a much stronger
signal. Both exist because they catch different attacker behavior: a lone
odd query from an interactive session (rule) versus a sustained automated
channel (behavior).
"""

from __future__ import annotations

import math
from typing import Any

from ..models import Severity, ThreatCategory
from ..rule_engine import Rule

_LONG_QUERY_CHARS = 50
_MANY_LABELS = 6
_ENTROPY_LABEL_MIN_LEN = 12
_ENTROPY_THRESHOLD = 3.5


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts: dict[str, int] = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(s)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _is_anomalous_dns_shape(event: dict[str, Any], structured: dict[str, Any]) -> bool:
    if event.get("event_type") != "zeek_dns":
        return False
    query = (structured.get("query") or "").rstrip(".")
    if not query:
        return False
    labels = query.split(".")
    label = labels[0]
    long_query = len(query) > _LONG_QUERY_CHARS
    many_labels = len(labels) >= _MANY_LABELS
    high_entropy = len(label) >= _ENTROPY_LABEL_MIN_LEN and _shannon_entropy(label) > _ENTROPY_THRESHOLD
    return long_query or many_labels or high_entropy


def _describe_anomalous_dns_shape(event: dict[str, Any], structured: dict[str, Any]) -> str:
    query = structured.get("query", "unknown")
    return f"DNS query shape consistent with tunneling/DGA encoding: {query}"


RULES: list[Rule] = [
    Rule(
        rule_id="DNSTUNNEL-001",
        title="Anomalously-shaped DNS query",
        category=ThreatCategory.DNS_TUNNELING,
        base_severity=Severity.LOW,
        matcher=_is_anomalous_dns_shape,
        describe=_describe_anomalous_dns_shape,
    ),
]
