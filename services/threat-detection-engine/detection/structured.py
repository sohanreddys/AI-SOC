"""Recovers structured, per-source fields from a normalized event.

The problem this solves: Phase 3's `UnifiedEvent` schema is fixed by the
assignment spec — `timestamp`, `host`, `user`, `process`, `event_type`,
`severity`, `source`, `description`, `raw_log`, `mitre_mapping`,
`risk_score`, nothing else. That's the right shape for a human-facing
timeline, but a port-scan detector needs a destination port as an *int* it
can put in a set, not buried in the sentence
"Connection opened: 127.0.0.1:1234 -> 1.2.3.4:443 [ESTABLISHED] (pid 5678)".

Design decision — recover structured fields from `raw_log` instead of
widening the Phase 3 schema: `raw_log` already carries everything the
original collector captured, in JSON, for every source except one. Tracing
through how Phase 3 builds it (`BaseNormalizer.normalize()` in the
normalization engine) — for `process`, `network`, `file`, and the crash-
report-flavored `system` events, `raw_log` is `json.dumps(data)` where
`data` is the exact dict the collection engine emitted, so `json.loads`
recovers it byte-for-byte. For `zeek` and the `log stream`-backed
`system`/`authentication` events, `raw_log` is the original raw line, and
that raw line already *is* JSON (`log stream --style ndjson`, Zeek's
`LogAscii::use_json`). Only `wireshark` breaks the pattern — tshark's
`-T fields` output is a delimited line, not JSON, by design (see the
collection engine's `packet_capture.py` docstring on why `-T fields` was
chosen over `-T json`) — so that one source gets its own small parser below
using the exact field order and separator the collector wrote.

This keeps Phase 3's schema exactly as specified while still giving the
detection engine the structured access it needs — a shim at the boundary,
not a change to the contract on either side.
"""

from __future__ import annotations

import json
from typing import Any

# Must match agents/log-collection-engine/engine/collectors/packet_capture.py
_WIRESHARK_FIELDS = [
    "time_epoch",
    "src_ip",
    "dst_ip",
    "tcp_srcport",
    "tcp_dstport",
    "udp_srcport",
    "udp_dstport",
    "protocol",
    "frame_len",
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


def zeek_conn_tuple(data: dict[str, Any]) -> tuple[str, str, str, str]:
    """Same nested-vs-flat defensive handling as the Phase 3 Zeek parser —
    see normalization-engine/normalizer/parsers/zeek_log.py for why."""
    nested = data.get("id")
    if isinstance(nested, dict):
        return (
            str(nested.get("orig_h", "?")),
            str(nested.get("orig_p", "?")),
            str(nested.get("resp_h", "?")),
            str(nested.get("resp_p", "?")),
        )
    return (
        str(data.get("id.orig_h", "?")),
        str(data.get("id.orig_p", "?")),
        str(data.get("id.resp_h", "?")),
        str(data.get("id.resp_p", "?")),
    )


def split_host_port(address: str | None) -> tuple[str | None, int | None]:
    if not address or ":" not in address:
        return None, None
    host, _, port = address.rpartition(":")
    try:
        return host, int(port)
    except ValueError:
        return host, None
