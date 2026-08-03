"""Turns "thousands of logs" into what an LLM can actually reason over.

The problem this module solves: an LLM context window is finite and its
cost scales with tokens sent, but this service's whole premise is "given
thousands of logs." Dumping raw JSONL at a model either doesn't fit, costs
far more than it should, or drowns the handful of genuinely relevant lines
in noise the model has to read past. Two compression strategies, applied to
the two input streams this service reads (mirroring the AI engine's own
two-stream design in Phase 5):

- **`LogDigest`** turns thousands of *normalized events* into one compact
  statistical summary — counts by category/severity/host, plus a small
  sample of the highest-risk individual events. This is what "explain the
  attack" and the two roll-up reports (executive/analyst) reason over: the
  shape of the whole run, not every line in it.
- **`IncidentCluster`** turns Phase 4's *detections* — already a much
  smaller, higher-signal stream than raw events — into coarser incidents by
  grouping detections on the same host that occur close together in time.
  A persistence write, a reverse shell, and a dozen port-scan detections
  all on one host within an hour are one attacker story, not twelve
  unrelated tickets; per-detection capabilities (summary, attacker
  behavior, MITRE mapping, remediation, impact) reason over one cluster at
  a time, at the granularity an analyst actually thinks in.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

_SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def _event_epoch(timestamp: str | None) -> float | None:
    if not timestamp:
        return None
    try:
        return datetime.fromisoformat(timestamp.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


# --------------------------------------------------------------------------- #
# LogDigest — compress thousands of normalized events into one summary.
# --------------------------------------------------------------------------- #
@dataclass
class LogDigest:
    total_events: int
    start_time: str | None
    end_time: str | None
    category_counts: dict[str, int]
    severity_counts: dict[str, int]
    top_hosts: list[tuple[str, int]]
    top_processes: list[tuple[str, int]]
    sample_high_risk_events: list[dict[str, Any]]


def build_log_digest(events: list[dict[str, Any]], top_n: int = 10, sample_n: int = 15) -> LogDigest:
    category_counts: dict[str, int] = {}
    severity_counts: dict[str, int] = {}
    host_counts: dict[str, int] = {}
    process_counts: dict[str, int] = {}
    timestamps: list[str] = []

    for event in events:
        category_counts[event.get("source", "unknown")] = category_counts.get(event.get("source", "unknown"), 0) + 1
        severity_counts[event.get("severity", "info")] = severity_counts.get(event.get("severity", "info"), 0) + 1
        host = event.get("host")
        if host:
            host_counts[host] = host_counts.get(host, 0) + 1
        process = (event.get("process") or {}).get("name")
        if process:
            process_counts[process] = process_counts.get(process, 0) + 1
        ts = event.get("timestamp")
        if ts:
            timestamps.append(ts)

    timestamps.sort()
    sample = sorted(events, key=lambda e: e.get("risk_score") or 0, reverse=True)[:sample_n]

    return LogDigest(
        total_events=len(events),
        start_time=timestamps[0] if timestamps else None,
        end_time=timestamps[-1] if timestamps else None,
        category_counts=category_counts,
        severity_counts=severity_counts,
        top_hosts=sorted(host_counts.items(), key=lambda kv: -kv[1])[:top_n],
        top_processes=sorted(process_counts.items(), key=lambda kv: -kv[1])[:top_n],
        sample_high_risk_events=[
            {"timestamp": e.get("timestamp"), "host": e.get("host"), "description": e.get("description"), "risk_score": e.get("risk_score")}
            for e in sample
        ],
    )


def digest_to_text(digest: LogDigest) -> str:
    categories = ", ".join(f"{k}={v}" for k, v in sorted(digest.category_counts.items(), key=lambda kv: -kv[1]))
    severities = ", ".join(f"{k}={v}" for k, v in sorted(digest.severity_counts.items(), key=lambda kv: -kv[1]))
    hosts = ", ".join(f"{h} ({n})" for h, n in digest.top_hosts) or "(none)"
    processes = ", ".join(f"{p} ({n})" for p, n in digest.top_processes) or "(none)"
    samples = "\n".join(
        f"  - [{e['timestamp']}] {e['host']}: {e['description']} (risk {e['risk_score']})"
        for e in digest.sample_high_risk_events
    ) or "  (none)"

    return (
        f"{digest.total_events} log event(s) from {digest.start_time or '?'} to {digest.end_time or '?'}.\n"
        f"By source category: {categories}\n"
        f"By severity: {severities}\n"
        f"Top hosts: {hosts}\n"
        f"Top processes: {processes}\n"
        f"Highest-risk sample events:\n{samples}"
    )


# --------------------------------------------------------------------------- #
# IncidentCluster — group related Phase 4 detections into one incident.
# --------------------------------------------------------------------------- #
@dataclass
class IncidentCluster:
    cluster_id: str
    host: str
    detections: list[dict[str, Any]]
    start_time: str
    end_time: str
    categories: list[str]
    max_severity: str
    max_risk_score: int


def cluster_detections(detections: list[dict[str, Any]], window_seconds: float = 3600.0) -> list[IncidentCluster]:
    """Single-linkage chaining within `window_seconds`, grouped by host first.

    Two detections on the *same host* join one cluster if they're within
    `window_seconds` of the cluster's most recent member — a chain, not a
    fixed window from the first detection, so a slow-moving attacker (write
    persistence, wait, open a connection, wait, scan) still clusters as one
    incident as long as no single gap exceeds the window.
    """
    by_host: dict[str, list[dict[str, Any]]] = {}
    for detection in detections:
        host = detection.get("host", "unknown")
        by_host.setdefault(host, []).append(detection)

    clusters: list[IncidentCluster] = []
    for host, host_detections in by_host.items():
        host_detections.sort(key=lambda d: d.get("timestamp") or "")
        current: list[dict[str, Any]] = []
        last_epoch: float | None = None

        def flush(bucket: list[dict[str, Any]]) -> None:
            if not bucket:
                return
            times = [d.get("timestamp") or "" for d in bucket]
            severities = [_SEVERITY_RANK.get(d.get("severity"), 0) for d in bucket]
            max_idx = severities.index(max(severities))
            clusters.append(
                IncidentCluster(
                    cluster_id=f"{host}-{times[0]}",
                    host=host,
                    detections=list(bucket),
                    start_time=min(times),
                    end_time=max(times),
                    categories=sorted({d.get("category", "unknown") for d in bucket}),
                    max_severity=bucket[max_idx].get("severity", "info"),
                    max_risk_score=max((d.get("risk_score") or 0) for d in bucket),
                )
            )

        for detection in host_detections:
            epoch = _event_epoch(detection.get("timestamp"))
            if last_epoch is not None and epoch is not None and (epoch - last_epoch) > window_seconds:
                flush(current)
                current = []
            current.append(detection)
            if epoch is not None:
                last_epoch = epoch
        flush(current)

    return clusters


def cluster_context(cluster: IncidentCluster, evidence_limit: int = 20) -> dict[str, Any]:
    detections_text = "\n".join(
        f"  - [{d.get('severity')}] {d.get('title')} (risk {d.get('risk_score')}, rule/behavior {d.get('rule_id')})"
        for d in cluster.detections
    ) or "  (none)"

    evidence: list[dict[str, Any]] = []
    for detection in cluster.detections:
        evidence.extend(detection.get("evidence") or [])
    evidence_text = "\n".join(
        f"  - [{e.get('timestamp')}] {e.get('summary')}" for e in evidence[:evidence_limit]
    ) or "  (none)"

    return {
        "host": cluster.host,
        "categories": ", ".join(cluster.categories),
        "start_time": cluster.start_time,
        "end_time": cluster.end_time,
        "max_severity": cluster.max_severity,
        "max_risk_score": cluster.max_risk_score,
        "detections_text": detections_text,
        "evidence_text": evidence_text,
    }
