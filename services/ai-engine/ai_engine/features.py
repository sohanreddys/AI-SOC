"""Feature engineering shared by every classical ML model in this engine.

Design decision — one vectorizer, not one per model: Isolation Forest, the
Random Forest log classifier, and the XGBoost threat classifier all consume
the *same* per-event feature vector (`FEATURE_SCHEMA`). Training three
separate feature pipelines would triple the surface area for a feature to
silently drift out of sync between training and inference — a classic,
hard-to-detect ML bug. One schema, one `extract_event_features()` function,
called identically at training time (`training.py`) and at inference time
(`pipeline.py`), guarantees the columns a model was fit on are exactly the
columns it scores.

Design decision — a fixed-order feature list (`FEATURE_SCHEMA`), not a
dict fed straight to the model: scikit-learn and XGBoost both require a
stable column order across every `fit()`/`predict()` call. Returning a dict
from `extract_event_features()` keeps the extraction logic readable (each
feature is named, not a magic array index), and `to_vector()` is the one
place that imposes the fixed order the models actually need — so the
schema can grow (append a name to the list) without touching every call
site that builds a vector.

Design decision — structured fields are recovered from `raw_log` here too,
independently of the detection engine's `structured.py`: this module is
part of the AI engine's own 24/7 service, and per the service-independence
principle established across this pipeline (see the collection/normalization/
detection engines' READMEs), a live service duplicates a small utility
rather than importing across a service boundary. This is the same ~30-line
recovery logic, not a coincidence — every downstream service needs it for
the same reason: Phase 3's schema deliberately doesn't carry per-source
structured fields at the top level.
"""

from __future__ import annotations

import json
import math
import re
from datetime import datetime
from typing import Any

import numpy as np

FEATURE_SCHEMA: list[str] = [
    "severity_rank",
    "risk_score",
    "mitre_count",
    "mitre_max_confidence",
    "is_process",
    "is_network",
    "is_wireshark",
    "is_zeek",
    "is_file",
    "is_authentication",
    "is_system",
    "hour_sin",
    "hour_cos",
    "is_off_hours",
    "has_user",
    "cmdline_length",
    "cmdline_entropy",
    "is_shell_binary",
    "exe_in_persistence_path",
    "exe_in_hidden_dir",
    "dst_port_is_well_known",
    "dst_port_is_suspicious",
    "description_length",
]

WINDOW_FEATURE_SCHEMA: list[str] = [
    "event_count",
    "distinct_processes",
    "distinct_dst_ports",
    "distinct_dst_ips",
    "auth_failure_count",
    "file_write_count",
    "persistence_write_count",
    "total_bytes",
    "off_hours_ratio",
    "distinct_users",
]

_SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
_MITRE_CONFIDENCE_RANK = {"low": 1, "medium": 2, "high": 3}
_SHELL_BINARIES = {"nc", "ncat", "netcat", "socat", "bash", "sh", "zsh"}
_PERSISTENCE_MARKERS = ("LaunchAgents", "LaunchDaemons", "StartupItems")
_HIDDEN_DIR_PATTERN = re.compile(r"/\.[^/]+/")
_WELL_KNOWN_PORTS = {80, 443, 22, 53, 25, 993, 995, 143, 3306, 5432}
_SUSPICIOUS_PORTS = {4444, 1337, 31337, 6666, 8081, 23}

_WIRESHARK_FIELDS = [
    "time_epoch", "src_ip", "dst_ip", "tcp_srcport", "tcp_dstport",
    "udp_srcport", "udp_dstport", "protocol", "frame_len",
]
_WIRESHARK_SEP = "\x1f"


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts: dict[str, int] = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(s)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _recover_structured(event: dict[str, Any]) -> dict[str, Any]:
    raw_log = event.get("raw_log")
    if not raw_log:
        return {}
    if event.get("source") == "wireshark":
        parts = raw_log.split(_WIRESHARK_SEP)
        if len(parts) != len(_WIRESHARK_FIELDS):
            return {}
        values = dict(zip(_WIRESHARK_FIELDS, parts))
        dst_port = values["tcp_dstport"] or values["udp_dstport"] or None
        return {"dst_port": int(dst_port) if dst_port else None}
    try:
        parsed = json.loads(raw_log)
    except (json.JSONDecodeError, TypeError):
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _event_hour(event: dict[str, Any]) -> int:
    ts = event.get("timestamp")
    if not ts:
        return 12
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00")).hour
    except ValueError:
        return 12


def _dst_port(event: dict[str, Any], structured: dict[str, Any]) -> int | None:
    source = event.get("source")
    if source == "network":
        remote = structured.get("remote_address") or ""
        if ":" in remote:
            try:
                return int(remote.rsplit(":", 1)[-1])
            except ValueError:
                return None
        return None
    if source == "wireshark":
        return structured.get("dst_port")
    return None


def extract_event_features(event: dict[str, Any]) -> dict[str, float]:
    """Pure function: one normalized event -> one named feature dict.

    Never raises on malformed input — a missing or oddly-typed field just
    yields that feature's neutral default (0.0), consistent with every
    other stage of this pipeline's "degrade, don't crash" philosophy.
    """
    structured = _recover_structured(event)
    source = event.get("source", "")
    process = event.get("process") or {}
    mitre = event.get("mitre_mapping") or []

    hour = _event_hour(event)
    cmdline_raw = process.get("cmdline")
    cmdline = " ".join(str(a) for a in cmdline_raw) if isinstance(cmdline_raw, list) else str(cmdline_raw or "")
    exe = process.get("exe") or ""
    name = (process.get("name") or "").lower()
    description = event.get("description") or ""
    dst_port = _dst_port(event, structured)

    confidences = [_MITRE_CONFIDENCE_RANK.get(m.get("confidence"), 0) for m in mitre]

    return {
        "severity_rank": float(_SEVERITY_RANK.get(event.get("severity"), 0)),
        "risk_score": float(event.get("risk_score") or 0),
        "mitre_count": float(len(mitre)),
        "mitre_max_confidence": float(max(confidences) if confidences else 0),
        "is_process": float(source == "process"),
        "is_network": float(source == "network"),
        "is_wireshark": float(source == "wireshark"),
        "is_zeek": float(source == "zeek"),
        "is_file": float(source == "file"),
        "is_authentication": float(source == "authentication"),
        "is_system": float(source == "system"),
        "hour_sin": math.sin(2 * math.pi * hour / 24),
        "hour_cos": math.cos(2 * math.pi * hour / 24),
        "is_off_hours": float(hour < 6 or hour >= 22),
        "has_user": float(bool(event.get("user"))),
        "cmdline_length": float(len(cmdline)),
        "cmdline_entropy": _shannon_entropy(cmdline),
        "is_shell_binary": float(name in _SHELL_BINARIES),
        "exe_in_persistence_path": float(any(m in exe for m in _PERSISTENCE_MARKERS)),
        "exe_in_hidden_dir": float(bool(_HIDDEN_DIR_PATTERN.search(exe))),
        "dst_port_is_well_known": float(dst_port in _WELL_KNOWN_PORTS),
        "dst_port_is_suspicious": float(dst_port in _SUSPICIOUS_PORTS),
        "description_length": float(len(description)),
    }


def to_vector(features: dict[str, float], schema: list[str] = FEATURE_SCHEMA) -> np.ndarray:
    return np.array([features.get(name, 0.0) for name in schema], dtype=float)


class HostWindowAggregator:
    """Tumbling per-host windows of behavioral counters, feeding Isolation Forest.

    Design decision — tumbling, not sliding: Isolation Forest scores a
    *summary statistic* of a time period (how many distinct ports did this
    host touch in the last five minutes), not individual events. A sliding
    window (Phase 4's `BehaviorEngine` approach) is right when you need "is
    this true right now" on every event; a tumbling window is right when
    you need "what did the last five minutes look like as one data point"
    for a batch model — recomputing overlapping windows on every event
    would mean scoring near-duplicate feature vectors thousands of times
    for no additional signal.
    """

    def __init__(self, window_seconds: float = 300.0):
        self.window_seconds = window_seconds
        self._state: dict[str, dict[str, Any]] = {}

    def observe(self, event: dict[str, Any]) -> tuple[str, dict[str, float]] | None:
        host = event.get("host")
        if not host:
            return None
        at = self._event_epoch(event)
        window = self._state.get(host)
        if window is None:
            self._state[host] = self._new_window(at)
            window = self._state[host]

        closed = None
        if at - window["start"] >= self.window_seconds:
            closed = (host, self._finalize(window))
            self._state[host] = window = self._new_window(at)

        self._accumulate(window, event, at)
        return closed

    def flush(self, host: str) -> tuple[str, dict[str, float]] | None:
        window = self._state.pop(host, None)
        if window is None or window["event_count"] == 0:
            return None
        return host, self._finalize(window)

    def flush_all(self) -> list[tuple[str, dict[str, float]]]:
        results = []
        for host in list(self._state.keys()):
            result = self.flush(host)
            if result is not None:
                results.append(result)
        return results

    @staticmethod
    def _new_window(start: float) -> dict[str, Any]:
        return {
            "start": start,
            "event_count": 0,
            "processes": set(),
            "dst_ports": set(),
            "dst_ips": set(),
            "auth_failures": 0,
            "file_writes": 0,
            "persistence_writes": 0,
            "total_bytes": 0.0,
            "off_hours_events": 0,
            "users": set(),
        }

    def _accumulate(self, window: dict[str, Any], event: dict[str, Any], at: float) -> None:
        structured = _recover_structured(event)
        window["event_count"] += 1

        process = event.get("process") or {}
        if process.get("name"):
            window["processes"].add(process["name"])

        dst_port = _dst_port(event, structured)
        if dst_port is not None:
            window["dst_ports"].add(dst_port)

        if event.get("source") == "network":
            remote = structured.get("remote_address") or ""
            if ":" in remote:
                window["dst_ips"].add(remote.rsplit(":", 1)[0])
        elif event.get("source") == "zeek" and event.get("event_type") == "zeek_conn":
            nested = structured.get("id")
            resp_h = nested.get("resp_h") if isinstance(nested, dict) else structured.get("id.resp_h")
            if resp_h:
                window["dst_ips"].add(resp_h)
            try:
                window["total_bytes"] += float(structured.get("orig_bytes") or 0)
            except (TypeError, ValueError):
                pass

        if event.get("source") == "authentication":
            if any(m.get("technique_id") == "T1110" for m in (event.get("mitre_mapping") or [])):
                window["auth_failures"] += 1

        if event.get("source") == "file":
            if event.get("event_type") in {"file_created", "file_modified"}:
                window["file_writes"] += 1
                path = structured.get("path") or ""
                if any(m in path for m in _PERSISTENCE_MARKERS):
                    window["persistence_writes"] += 1

        if _event_hour(event) < 6 or _event_hour(event) >= 22:
            window["off_hours_events"] += 1

        if event.get("user"):
            window["users"].add(event["user"])

    @staticmethod
    def _finalize(window: dict[str, Any]) -> dict[str, float]:
        count = max(window["event_count"], 1)
        return {
            "event_count": float(window["event_count"]),
            "distinct_processes": float(len(window["processes"])),
            "distinct_dst_ports": float(len(window["dst_ports"])),
            "distinct_dst_ips": float(len(window["dst_ips"])),
            "auth_failure_count": float(window["auth_failures"]),
            "file_write_count": float(window["file_writes"]),
            "persistence_write_count": float(window["persistence_writes"]),
            "total_bytes": float(window["total_bytes"]),
            "off_hours_ratio": window["off_hours_events"] / count,
            "distinct_users": float(len(window["users"])),
        }

    @staticmethod
    def _event_epoch(event: dict[str, Any]) -> float:
        ts = event.get("timestamp")
        if not ts:
            import time

            return time.time()
        try:
            return datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()
        except ValueError:
            import time

            return time.time()
