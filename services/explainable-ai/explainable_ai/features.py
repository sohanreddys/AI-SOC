"""The exact feature vocabulary `ai-engine`'s classical models were
trained on -- reimplemented here byte-for-byte from `ai-engine/ai_engine/
features.py`, not imported, per the per-service isolation convention
this project has followed throughout (see `endpoint-telemetry-framework/
FOLDER_STRUCTURE.md` for the canonical statement of it).

Design decision — this one has a correctness constraint no other
reimplemented utility in this project carries: `FEATURE_SCHEMA`'s column
order must match `ai-engine`'s copy *exactly*, or every SHAP value and
decision path this service computes would be silently attributed to the
wrong feature name (index 5 meaning `is_process` here but `is_network`
in the model that was actually trained). `tests/test_features_schema_parity.py`
guards this directly -- it imports `ai-engine`'s real `features.py` (a
test-only, explicitly-scoped exception to the isolation convention, not
a runtime dependency) and asserts byte-for-byte equality against this
module's `FEATURE_SCHEMA` and `extract_event_features()` output on a
shared fixture event, so a schema change on one side that isn't mirrored
on the other fails CI immediately instead of silently corrupting every
explanation this service produces.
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
    Never raises on malformed input -- see `ai-engine`'s own docstring
    for this same function; that reasoning is unchanged here."""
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
