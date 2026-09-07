"""In-memory store: loads real pipeline output (or demo data), serves every
router's queries, and incrementally tails the real files for live updates.

Design decision — an in-memory dict, not a database: this dashboard reads
data another service already persisted to disk (the detection engine's
`detections.jsonl`), doesn't need to survive a restart with state a restart
can't just reconstruct by re-reading that file, and the data volume a
single-host SOC produces (thousands of alerts, not millions) comfortably
fits in memory. Adding a database here would be infrastructure this
component's actual job doesn't need — the same reasoning the earlier
phases used to skip Kafka in favor of JSONL files.

Design decision — one `DataStore` instance, one `threading.Lock`, read by
both the sync REST handlers and the async WebSocket broadcaster: FastAPI
runs sync path functions in a thread pool, so concurrent reads/writes from
different requests are real, not just theoretical. The lock is held only
for the brief dict mutation, never across a query — queries snapshot what
they need and release immediately.

Design decision — demo mode is a real code path, not a special case bolted
on: `_is_demo` is decided once, at startup, by whether the real detections
file has any content. Every query method afterward runs identically either
way — `is_demo_data` just rides along on the response so the frontend can
show it, exactly like every fallback flag in the phases before this one.
"""

from __future__ import annotations

import json
import logging
import re
import threading
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from .config import Paths
from .demo_data import generate_demo_detections, generate_demo_network_pairs

logger = logging.getLogger("dashboard.data_store")

_SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
_IP_PATTERN = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

# system_health() tuning -- see that method's own docstring for why
# status/freshness stay mtime-based while events_last_hour is computed
# from the records' own timestamps.
_HEALTH_FRESH_SECONDS = 300
_HEALTH_WINDOW_SECONDS = 3600
_HEALTH_TAIL_BYTES = 262_144  # 256KB -- see _tail_read_lines
_HEALTH_FUTURE_TOLERANCE_SECONDS = 60  # small clock-skew allowance, not a license to fabricate "live" data


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _parse_ts(ts: str | None) -> datetime | None:
    if not ts:
        return None
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except ValueError:
        return None


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    records = []
    with open(path, "r") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return records


def _tail_read_lines(path: Path, max_bytes: int) -> list[str]:
    """Reads at most the last `max_bytes` of `path`, not the whole file --
    system_health() only needs recent records to compute an hourly event
    rate, and these pipeline files are append-only, so recent events are
    always at the end. Bounds the read regardless of total file size,
    rather than re-parsing a multi-megabyte JSONL on every health-check
    poll (the dashboard polls this endpoint every few seconds). The
    first line read after seeking mid-file is discarded, since the seek
    almost certainly landed inside it rather than at its start."""
    size = path.stat().st_size
    with open(path, "rb") as fh:
        if size > max_bytes:
            fh.seek(size - max_bytes)
            fh.readline()
        raw_lines = fh.readlines()
    lines = []
    for raw in raw_lines:
        line = raw.decode("utf-8", errors="replace").strip()
        if line:
            lines.append(line)
    return lines


def _count_events_last_hour(path: Path, now: datetime) -> int:
    """Real per-record event count in the trailing hour, from each
    record's own `timestamp` field. Never raises and never fabricates --
    a malformed line, a record with no/unparseable timestamp, an empty
    file, or a missing file all just contribute zero, the same
    honest-degradation contract every other reader in this module
    already follows. Handles a naive (no-offset) timestamp by assuming
    UTC rather than crashing when compared against an aware `now`, and
    tolerates a slightly-future timestamp (clock skew) via
    `_HEALTH_FUTURE_TOLERANCE_SECONDS` instead of silently dropping it."""
    if not path.exists():
        return 0
    try:
        if path.stat().st_size == 0:
            return 0
        lines = _tail_read_lines(path, _HEALTH_TAIL_BYTES)
    except OSError:
        return 0

    window_start = now - timedelta(seconds=_HEALTH_WINDOW_SECONDS)
    future_cutoff = now + timedelta(seconds=_HEALTH_FUTURE_TOLERANCE_SECONDS)
    count = 0
    for line in lines:
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            continue
        ts = _parse_ts(record.get("timestamp"))
        if ts is None:
            continue
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        if window_start <= ts <= future_cutoff:
            count += 1
    return count


class _FileTailPosition:
    """Tracks a byte offset into a file, resetting cleanly if the file was
    rotated (truncated or replaced) since the last read — same inode-change
    detection every collector/tailer in this pipeline already uses."""

    def __init__(self, path: Path):
        self.path = path
        self._offset = 0
        self._ino: tuple[int, int] | None = None

    def read_new_lines(self) -> list[str]:
        if not self.path.exists():
            return []
        stat = self.path.stat()
        current_ino = (stat.st_dev, stat.st_ino)
        if self._ino is not None and current_ino != self._ino:
            self._offset = 0  # rotated — start over on the new file
        self._ino = current_ino

        if stat.st_size < self._offset:
            self._offset = 0  # truncated in place

        with open(self.path, "r") as fh:
            fh.seek(self._offset)
            lines = [line.strip() for line in fh if line.strip()]
            self._offset = fh.tell()
        return lines


class DataStore:
    def __init__(self, paths: Paths):
        self.paths = paths
        self._lock = threading.RLock()
        self._alerts: dict[str, dict[str, Any]] = {}
        self._fp_scores: dict[str, float] = {}
        self._ai_summaries: dict[str, str] = {}
        self._is_demo = False
        self._demo_network_pairs: list[dict[str, Any]] = []

        self._detections_tail = _FileTailPosition(paths.detections)
        self._ai_findings_tail = _FileTailPosition(paths.ai_findings)

        self._load_initial()

    # ------------------------------------------------------------------ #
    # Loading
    # ------------------------------------------------------------------ #
    def _load_initial(self) -> None:
        detections = _read_jsonl(self.paths.detections)
        if detections:
            self._is_demo = False
            for d in detections:
                # This runs during FastAPI's startup (see main.py's
                # lifespan()), with no surrounding try/except -- a single
                # record missing "detection_id" (a KeyError) used to crash
                # the whole app before it could even start serving
                # requests, on every restart, until the malformed line was
                # manually removed from detections.jsonl. detections.jsonl
                # is written by a separate service (threat-detection-engine)
                # this API has no control over, so it can't be assumed
                # well-formed. Matches the resilience refresh() already has
                # for its own per-line parsing. See
                # docs/ENTERPRISE_SECURITY_REVIEW.md §6.
                det_id = d.get("detection_id")
                if det_id is None:
                    logger.warning("skipping detection record with no detection_id: %r", d)
                    continue
                self._alerts[det_id] = d
            self._detections_tail.read_new_lines()  # mark current EOF as the tailing start point
        else:
            self._is_demo = True
            for d in generate_demo_detections():
                self._alerts[d["detection_id"]] = d
            self._demo_network_pairs = generate_demo_network_pairs(list(self._alerts.values()))

        for finding in _read_jsonl(self.paths.ai_findings):
            self._absorb_ai_finding(finding)
        self._ai_findings_tail.read_new_lines()

    def _absorb_ai_finding(self, finding: dict[str, Any]) -> None:
        if finding.get("type") == "false_positive_score":
            det_id = finding.get("detection_id")
            if det_id:
                self._fp_scores[det_id] = finding.get("false_positive_probability")
        elif finding.get("type") == "incident_summary":
            det_id = finding.get("detection_id")
            if det_id and finding.get("summary"):
                self._ai_summaries[det_id] = finding["summary"]

    @property
    def is_demo(self) -> bool:
        return self._is_demo

    # ------------------------------------------------------------------ #
    # Live refresh — returns newly-arrived alerts for the WebSocket broadcaster
    # ------------------------------------------------------------------ #
    def refresh(self) -> list[dict[str, Any]]:
        if self._is_demo:
            return []

        new_alerts: list[dict[str, Any]] = []
        for line in self._detections_tail.read_new_lines():
            try:
                d = json.loads(line)
            except json.JSONDecodeError:
                continue
            det_id = d.get("detection_id")
            if det_id is None:
                logger.warning("skipping detection record with no detection_id: %r", d)
                continue
            with self._lock:
                self._alerts[det_id] = d
            new_alerts.append(d)

        for line in self._ai_findings_tail.read_new_lines():
            try:
                finding = json.loads(line)
            except json.JSONDecodeError:
                continue
            with self._lock:
                self._absorb_ai_finding(finding)

        return new_alerts

    def inject_demo_tick(self) -> dict[str, Any]:
        """Demo mode only: synthesize one new alert so 'live monitoring' and
        'auto refresh' are genuinely demonstrable without a real pipeline
        running. See module docstring on why this is a real, disclosed code
        path rather than a hidden simulation."""
        new_detection = generate_demo_detections(n=1, seed=uuid.uuid4().int % 100000, hours_back=0)[0]
        new_detection["timestamp"] = _now_iso()
        with self._lock:
            self._alerts[new_detection["detection_id"]] = new_detection
        return new_detection

    # ------------------------------------------------------------------ #
    # Alert enrichment + queries
    # ------------------------------------------------------------------ #
    def enrich(self, detection: dict[str, Any]) -> dict[str, Any]:
        det_id = detection["detection_id"]
        return {
            "id": det_id,
            "timestamp": detection.get("timestamp", ""),
            "host": detection.get("host", "unknown"),
            "user": detection.get("user"),
            "process": detection.get("process"),
            "category": detection.get("category", "unknown"),
            "engine": detection.get("engine", "unknown"),
            "rule_id": detection.get("rule_id", ""),
            "title": detection.get("title", ""),
            "description": detection.get("description", ""),
            "severity": detection.get("severity", "info"),
            "risk_score": detection.get("risk_score", 0),
            "mitre_mapping": detection.get("mitre_mapping", []),
            "evidence": detection.get("evidence", []),
            "false_positive_probability": self._fp_scores.get(det_id),
            "ai_summary": self._ai_summaries.get(det_id),
        }

    def list_alerts(
        self,
        *,
        severity: str | None = None,
        category: str | None = None,
        host: str | None = None,
        search: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[dict[str, Any]], int]:
        with self._lock:
            items = list(self._alerts.values())

        if severity:
            items = [d for d in items if d.get("severity") == severity]
        if category:
            items = [d for d in items if d.get("category") == category]
        if host:
            items = [d for d in items if d.get("host") == host]
        if search:
            needle = search.lower()
            items = [
                d
                for d in items
                if needle in (d.get("title", "") + d.get("description", "") + d.get("host", "")).lower()
            ]

        items.sort(key=lambda d: d.get("timestamp", ""), reverse=True)
        total = len(items)
        page = items[offset : offset + limit]
        return [self.enrich(d) for d in page], total

    def get_alert(self, alert_id: str) -> dict[str, Any] | None:
        with self._lock:
            detection = self._alerts.get(alert_id)
        return self.enrich(detection) if detection else None

    # ------------------------------------------------------------------ #
    # Stats
    # ------------------------------------------------------------------ #
    def overview_stats(self) -> dict[str, Any]:
        with self._lock:
            items = list(self._alerts.values())

        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        risk_sum = 0
        hosts: set[str] = set()
        latest: str | None = None
        for d in items:
            sev = d.get("severity", "info")
            if sev in counts:
                counts[sev] += 1
            risk_sum += d.get("risk_score", 0)
            hosts.add(d.get("host", "unknown"))
            ts = d.get("timestamp")
            if ts and (latest is None or ts > latest):
                latest = ts

        total = len(items)
        avg_risk = (risk_sum / total) if total else 0.0

        # Overall risk score weights recent, severe alerts more heavily than
        # old, minor ones — a straight average would understate risk on a
        # day with one critical incident buried in routine low-severity noise.
        weighted_sum = 0.0
        weight_total = 0.0
        now = datetime.now(timezone.utc)
        for d in items:
            ts = _parse_ts(d.get("timestamp"))
            age_hours = (now - ts).total_seconds() / 3600 if ts else 48
            recency_weight = max(0.1, 1 - min(age_hours, 48) / 48)
            severity_weight = 1 + _SEVERITY_RANK.get(d.get("severity", "info"), 0)
            w = recency_weight * severity_weight
            weighted_sum += w * d.get("risk_score", 0)
            weight_total += w
        overall_risk_score = round(weighted_sum / weight_total) if weight_total else 0

        return {
            "total_alerts": total,
            "critical_count": counts["critical"],
            "high_count": counts["high"],
            "medium_count": counts["medium"],
            "low_count": counts["low"],
            "avg_risk_score": round(avg_risk, 1),
            "overall_risk_score": overall_risk_score,
            "active_hosts": len(hosts),
            "is_demo_data": self._is_demo,
            "last_updated": latest,
        }

    def timeseries(self, hours: int = 48, bucket_minutes: int = 60) -> list[dict[str, Any]]:
        with self._lock:
            items = list(self._alerts.values())

        now = datetime.now(timezone.utc)
        start = now - timedelta(hours=hours)
        n_buckets = max(1, (hours * 60) // bucket_minutes)
        buckets = [
            {"start": start + timedelta(minutes=i * bucket_minutes), "count": 0, "risk_sum": 0} for i in range(n_buckets)
        ]

        for d in items:
            ts = _parse_ts(d.get("timestamp"))
            if ts is None or ts < start:
                continue
            idx = int((ts - start).total_seconds() // (bucket_minutes * 60))
            if 0 <= idx < n_buckets:
                buckets[idx]["count"] += 1
                buckets[idx]["risk_sum"] += d.get("risk_score", 0)

        return [
            {
                "bucket": b["start"].isoformat(timespec="minutes").replace("+00:00", "Z"),
                "count": b["count"],
                "avg_risk": round(b["risk_sum"] / b["count"], 1) if b["count"] else 0.0,
            }
            for b in buckets
        ]

    def severity_counts(self) -> list[dict[str, Any]]:
        with self._lock:
            items = list(self._alerts.values())
        counts: dict[str, int] = {}
        for d in items:
            sev = d.get("severity", "info")
            counts[sev] = counts.get(sev, 0) + 1
        order = ["critical", "high", "medium", "low", "info"]
        return [{"severity": s, "count": counts.get(s, 0)} for s in order if counts.get(s)]

    def category_counts(self) -> list[dict[str, Any]]:
        with self._lock:
            items = list(self._alerts.values())
        counts: dict[str, int] = {}
        for d in items:
            cat = d.get("category", "unknown")
            counts[cat] = counts.get(cat, 0) + 1
        return sorted([{"category": c, "count": n} for c, n in counts.items()], key=lambda r: -r["count"])

    def mitre_heatmap(self) -> list[dict[str, Any]]:
        with self._lock:
            items = list(self._alerts.values())
        cells: dict[str, dict[str, Any]] = {}
        for d in items:
            for m in d.get("mitre_mapping", []):
                tid = m.get("technique_id")
                if not tid:
                    continue
                if tid not in cells:
                    cells[tid] = {
                        "technique_id": tid,
                        "technique_name": m.get("technique_name", tid),
                        "tactic": m.get("tactic", "unknown"),
                        "count": 0,
                    }
                cells[tid]["count"] += 1
        return sorted(cells.values(), key=lambda c: -c["count"])

    def top_attackers(self, limit: int = 10) -> list[dict[str, Any]]:
        with self._lock:
            items = list(self._alerts.values())
        by_host: dict[str, dict[str, Any]] = {}
        for d in items:
            host = d.get("host", "unknown")
            entry = by_host.setdefault(host, {"host": host, "alert_count": 0, "max_risk_score": 0, "categories": set(), "last_seen": ""})
            entry["alert_count"] += 1
            entry["max_risk_score"] = max(entry["max_risk_score"], d.get("risk_score", 0))
            entry["categories"].add(d.get("category", "unknown"))
            if d.get("timestamp", "") > entry["last_seen"]:
                entry["last_seen"] = d.get("timestamp", "")
        ranked = sorted(by_host.values(), key=lambda e: (-e["max_risk_score"], -e["alert_count"]))
        return [{**e, "categories": sorted(e["categories"])} for e in ranked[:limit]]

    def network_graph(self) -> dict[str, Any]:
        with self._lock:
            items = list(self._alerts.values())

        nodes: dict[str, dict[str, Any]] = {}
        edges: dict[tuple[str, str], dict[str, Any]] = {}

        def add_node(node_id: str, label: str, node_type: str, risk: int) -> None:
            existing = nodes.get(node_id)
            if existing is None or risk > existing["risk"]:
                nodes[node_id] = {"id": node_id, "label": label, "type": node_type, "risk": risk}

        if self._is_demo:
            for pair in self._demo_network_pairs:
                add_node(pair["host"], pair["host"], "host", pair["risk_score"])
                add_node(pair["remote"], pair["remote"], "remote", pair["risk_score"] if pair["suspicious"] else 0)
                key = (pair["host"], pair["remote"])
                edge = edges.setdefault(key, {"source": pair["host"], "target": pair["remote"], "weight": 0, "suspicious": False})
                edge["weight"] += pair["weight"]
                edge["suspicious"] = edge["suspicious"] or pair["suspicious"]
        else:
            # Real Detection dicts (Phase 4) carry no structured remote-IP
            # field — only the demo generator's synthetic detections do.
            # Best-effort fallback: pull IPv4-looking substrings out of the
            # free-text description/evidence, which is where a network- or
            # zeek-sourced detection's remote address actually shows up
            # (e.g. "Connection opened: 10.0.0.5:50000 -> 1.2.3.4:4444").
            # Detections with no such text simply don't contribute an edge —
            # this graph is deliberately partial on real data, not guessed.
            for d in items:
                host = d.get("host", "unknown")
                add_node(host, host, "host", d.get("risk_score", 0))
                text = d.get("description", "") + " " + " ".join(e.get("summary", "") for e in d.get("evidence", []))
                for remote in set(_IP_PATTERN.findall(text)):
                    if remote.startswith(("127.", "0.")):
                        continue
                    risky = d.get("risk_score", 0) >= 65
                    add_node(remote, remote, "remote", d.get("risk_score", 0) if risky else 0)
                    key = (host, remote)
                    edge = edges.setdefault(key, {"source": host, "target": remote, "weight": 0, "suspicious": False})
                    edge["weight"] += 1
                    edge["suspicious"] = edge["suspicious"] or risky

        return {"nodes": list(nodes.values()), "edges": list(edges.values())}

    def incident_timeline(self, window_seconds: float = 3600.0) -> list[dict[str, Any]]:
        with self._lock:
            items = list(self._alerts.values())

        by_host: dict[str, list[dict[str, Any]]] = {}
        for d in items:
            by_host.setdefault(d.get("host", "unknown"), []).append(d)

        clusters: list[dict[str, Any]] = []
        for host, host_detections in by_host.items():
            host_detections.sort(key=lambda d: d.get("timestamp", ""))
            current: list[dict[str, Any]] = []
            last_epoch: float | None = None

            def flush(bucket: list[dict[str, Any]]) -> None:
                if not bucket:
                    return
                times = [d.get("timestamp", "") for d in bucket]
                severities = [_SEVERITY_RANK.get(d.get("severity"), 0) for d in bucket]
                clusters.append(
                    {
                        "cluster_id": f"{host}-{times[0]}",
                        "host": host,
                        "start_time": min(times),
                        "end_time": max(times),
                        "categories": sorted({d.get("category", "unknown") for d in bucket}),
                        "max_severity": bucket[severities.index(max(severities))].get("severity", "info"),
                        "max_risk_score": max(d.get("risk_score", 0) for d in bucket),
                        "detection_count": len(bucket),
                        "alert_ids": [d["detection_id"] for d in bucket],
                    }
                )

            for d in host_detections:
                ts = _parse_ts(d.get("timestamp"))
                epoch = ts.timestamp() if ts else None
                if last_epoch is not None and epoch is not None and (epoch - last_epoch) > window_seconds:
                    flush(current)
                    current = []
                current.append(d)
                if epoch is not None:
                    last_epoch = epoch
            flush(current)

        clusters.sort(key=lambda c: c["start_time"], reverse=True)
        return clusters

    def system_health(self) -> dict[str, Any]:
        """Per-service health, each decided purely from that service's own
        telemetry file -- never from `self._is_demo` (a flag about the
        *alert* data this store is currently serving, unrelated to any one
        pipeline stage's individual health -- see this class's own
        docstring) and never from whether a process/container happens to
        be running, which this file-based dashboard has no way to observe
        at all. A missing or empty file honestly reports "unknown", never
        a fabricated "healthy" -- and one service's missing file (e.g.
        detections.jsonl before threat-detection-engine has ever run)
        must never affect another service's independently-computed status."""
        now = datetime.now(timezone.utc)
        checks = [
            ("collection-engine", self.paths.raw_events),
            ("normalization-engine", self.paths.normalized_events),
            ("detection-engine", self.paths.detections),
            ("ai-engine", self.paths.ai_findings),
            ("llm-security-analyst", self.paths.analyst_reports),
        ]
        services = []
        for name, path in checks:
            if not path.exists() or path.stat().st_size == 0:
                services.append({"service": name, "status": "unknown", "last_event_at": None, "events_last_hour": 0})
                continue
            mtime = datetime.fromtimestamp(path.stat().st_mtime, tz=timezone.utc)
            age_seconds = (now - mtime).total_seconds()
            status = "healthy" if age_seconds < _HEALTH_FRESH_SECONDS else "stale"
            services.append({
                "service": name,
                "status": status,
                "last_event_at": mtime.isoformat(timespec="seconds").replace("+00:00", "Z"),
                "events_last_hour": _count_events_last_hour(path, now),
            })
        return {"services": services, "is_demo_data": self._is_demo}
