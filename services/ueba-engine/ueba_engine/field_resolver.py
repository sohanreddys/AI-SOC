"""Recovers structured, per-source fields from a normalized event that
`log-normalization-engine`'s fixed `UnifiedEvent` schema doesn't carry at
the top level -- a destination port, a byte count, a username -- the
same reimplementation (per this project's per-service isolation
convention) as `threat-detection-engine/detection/structured.py`, the
original of this logic: `raw_log` is JSON for every source except
`wireshark`, which gets its own delimited-field parser matching the
collector's exact `tshark -T fields` output.
"""

from __future__ import annotations

import json
import time
from datetime import datetime
from typing import Any

_WIRESHARK_FIELDS = [
    "time_epoch", "src_ip", "dst_ip", "tcp_srcport", "tcp_dstport",
    "udp_srcport", "udp_dstport", "protocol", "frame_len",
]
_WIRESHARK_SEP = "\x1f"


def extract_structured(event: dict[str, Any]) -> dict[str, Any]:
    raw_log = event.get("raw_log")
    if not raw_log:
        return {}
    if event.get("source") == "wireshark":
        return _parse_wireshark_raw(raw_log)
    try:
        parsed = json.loads(raw_log)
    except (json.JSONDecodeError, TypeError):
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _parse_wireshark_raw(raw_log: str) -> dict[str, Any]:
    parts = raw_log.split(_WIRESHARK_SEP)
    if len(parts) != len(_WIRESHARK_FIELDS):
        return {}
    values = dict(zip(_WIRESHARK_FIELDS, parts))
    src_port = values["tcp_srcport"] or values["udp_srcport"] or None
    dst_port = values["tcp_dstport"] or values["udp_dstport"] or None
    return {
        "src_ip": values["src_ip"] or None,
        "dst_ip": values["dst_ip"] or None,
        "src_port": int(src_port) if src_port else None,
        "dst_port": int(dst_port) if dst_port else None,
        "protocol": values["protocol"] or None,
        "frame_len": int(values["frame_len"]) if values["frame_len"] else None,
    }


def split_host_port(address: str | None) -> tuple[str | None, int | None]:
    if not address or ":" not in address:
        return None, None
    host, _, port = address.rpartition(":")
    try:
        return host, int(port)
    except ValueError:
        return host, None


def event_epoch(event: dict[str, Any]) -> float:
    import time
    from datetime import datetime

    ts = event.get("timestamp")
    if not ts:
        return time.time()
    try:
        return datetime.fromisoformat(str(ts).replace("Z", "+00:00")).timestamp()
    except ValueError:
        return time.time()


def event_hour(event: dict[str, Any]) -> int | None:
    from datetime import datetime

    ts = event.get("timestamp")
    if not ts:
        return None
    try:
        return datetime.fromisoformat(str(ts).replace("Z", "+00:00")).hour
    except ValueError:
        return None


def is_off_hours(hour: int | None, *, start_hour: int = 20, end_hour: int = 6) -> bool:
    """Off-hours default window (20:00-06:00) -- a coarser, more
    conservative band than `detection-engineering-platform`'s sample
    rule (22:00-06:00), deliberately: UEBA's off-hours signal is one
    input among several feeding a composite score, not a standalone
    alert, so a slightly wider net here is corroborating evidence rather
    than the sole trigger."""
    if hour is None:
        return False
    if start_hour <= end_hour:
        return start_hour <= hour < end_hour
    return hour >= start_hour or hour < end_hour
