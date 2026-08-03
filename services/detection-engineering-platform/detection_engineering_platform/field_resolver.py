"""Resolves a rule condition's field name against one normalized event.

Two problems solved here, both because this project's normalized event
schema (`log-normalization-engine/normalizer/models.py`'s `UnifiedEvent` --
timestamp/host/user/process/event_type/severity/source/description/
raw_log/mitre_mapping/risk_score) is fixed and flat, while both Sigma
rules and this platform's own condition language want to reach into
per-source structured fields (a destination port, a command line) that
schema doesn't carry at the top level:

1. **Structured recovery from `raw_log`** — reimplemented here rather than
   imported, per this project's per-service isolation convention (see
   `threat-detection-engine/detection/structured.py`, the original of this
   logic, for the full reasoning: `raw_log` is JSON for every source except
   `wireshark`, which gets its own delimited-field parser matching the
   collector's exact output).

2. **Sigma field aliasing** — real Sigma rules are authored against
   Sysmon/Windows field names (`Image`, `CommandLine`, `User`,
   `ParentImage`...) that have no literal equivalent in this project's
   macOS-sourced schema. `_ALIASES` maps the common ones to this schema's
   real dotted paths so an imported Sigma rule has a fighting chance of
   matching something instead of silently never firing — an honest,
   partial mapping, not a claim that every Sysmon field has a macOS
   equivalent (most don't, and unmapped fields simply resolve to `None`,
   which then just never matches, same as any other unknown field).
"""

from __future__ import annotations

import json
from typing import Any

_WIRESHARK_FIELDS = [
    "time_epoch", "src_ip", "dst_ip", "tcp_srcport", "tcp_dstport",
    "udp_srcport", "udp_dstport", "protocol", "frame_len",
]
_WIRESHARK_SEP = "\x1f"

# Sigma/Sysmon field name -> this project's real dotted field path.
# Deliberately small and curated -- covers the fields this platform's own
# sample rules and condition_eval tests actually exercise, not an attempt
# at Sigma's full Sysmon taxonomy.
_ALIASES: dict[str, str] = {
    "Image": "process.exe",
    "OriginalFileName": "process.name",
    "CommandLine": "process.cmdline",
    "ParentImage": "process.exe",
    "User": "user",
    "Computer": "host",
    "DestinationPort": "dst_port",
    "DestinationIp": "dst_ip",
    "SourceIp": "src_ip",
    "SourcePort": "src_port",
}


def _extract_structured(event: dict[str, Any]) -> dict[str, Any]:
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


def _get_path(obj: Any, path: str) -> Any:
    current = obj
    for part in path.split("."):
        if isinstance(current, dict):
            current = current.get(part)
        else:
            return None
        if current is None:
            return None
    return current


def resolve_field(event: dict[str, Any], field_name: str) -> Any:
    """Returns the field's value from `event`, checking (in order): a
    direct dotted path into the event itself, the Sigma alias table, then
    a dotted path into the source's recovered structured fields. `None`
    if nothing matches -- callers treat that as "field absent," never as
    an error, since a rule referencing a field this event's source
    doesn't carry is a normal, expected non-match, not a bug."""
    direct = _get_path(event, field_name)
    if direct is not None:
        return direct

    aliased = _ALIASES.get(field_name)
    if aliased is not None:
        via_alias = _get_path(event, aliased)
        if via_alias is not None:
            return via_alias

    structured = _extract_structured(event)
    target = aliased or field_name
    return _get_path(structured, target)
