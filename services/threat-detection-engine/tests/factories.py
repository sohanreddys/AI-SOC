"""Builds normalized-event dicts shaped exactly like Phase 3's real output.

Centralized here so every test constructs events the same, realistic way —
including `raw_log` in the same shape the normalization engine actually
produces (JSON for most sources, the unit-separated tshark line for
wireshark) — rather than each test file inventing its own shortcut shape
that `structured.py` wouldn't actually be able to parse.
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

_BASE_TIME = datetime(2026, 7, 28, 12, 0, 0, tzinfo=timezone.utc)


def iso(offset_seconds: float = 0.0) -> str:
    return (_BASE_TIME + timedelta(seconds=offset_seconds)).isoformat(timespec="microseconds").replace("+00:00", "Z")


def base_event(**overrides: Any) -> dict[str, Any]:
    event = {
        "event_id": str(uuid.uuid4()),
        "timestamp": iso(0),
        "host": "test-host",
        "user": None,
        "process": None,
        "event_type": "event",
        "severity": "info",
        "source": "system",
        "description": "",
        "raw_log": "{}",
        "mitre_mapping": [],
        "risk_score": 5,
    }
    event.update(overrides)
    return event


def process_event(
    name: str,
    exe: str,
    cmdline: list[str],
    *,
    pid: int = 100,
    ppid: int = 1,
    username: str | None = "sohan",
    event_type: str = "process_start",
    **overrides: Any,
) -> dict[str, Any]:
    process = {"name": name, "pid": pid, "ppid": ppid, "exe": exe, "cmdline": cmdline}
    verb = "started" if event_type == "process_start" else "stopped"
    data = {"pid": pid, "ppid": ppid, "name": name, "exe": exe, "cmdline": cmdline, "username": username}
    return base_event(
        source="process",
        event_type=event_type,
        user=username,
        process=process,
        description=f"Process '{name}' (pid {pid}) {verb}, owned by {username}",
        raw_log=json.dumps(data),
        **overrides,
    )


def file_event(path: str, *, event_type: str = "file_created", **overrides: Any) -> dict[str, Any]:
    verb = {"file_created": "created", "file_modified": "modified", "file_deleted": "deleted"}.get(event_type, "changed")
    data = {"path": path, "src_path": path, "is_directory": False}
    return base_event(
        source="file",
        event_type=event_type,
        description=f"File {verb}: {path}",
        raw_log=json.dumps(data),
        **overrides,
    )


def network_event(
    pid: int,
    local_address: str,
    remote_address: str,
    *,
    status: str = "ESTABLISHED",
    event_type: str = "network_connection_open",
    **overrides: Any,
) -> dict[str, Any]:
    verb = "opened" if event_type == "network_connection_open" else "closed"
    data = {"pid": pid, "local_address": local_address, "remote_address": remote_address, "status": status}
    return base_event(
        source="network",
        event_type=event_type,
        process={"pid": pid},
        description=f"Connection {verb}: {local_address} -> {remote_address} [{status}] (pid {pid})",
        raw_log=json.dumps(data),
        **overrides,
    )


def wireshark_event(
    src_ip: str, dst_ip: str, src_port: int, dst_port: int, *, protocol: str = "TCP", frame_len: int = 60, **overrides: Any
) -> dict[str, Any]:
    sep = "\x1f"
    is_tcp = protocol.upper().startswith("TCP") or protocol.upper() == "TLSV1.3" or protocol.upper() == "TLS"
    fields = [
        "1785400000.0",
        src_ip,
        dst_ip,
        str(src_port) if is_tcp else "",
        str(dst_port) if is_tcp else "",
        "" if is_tcp else str(src_port),
        "" if is_tcp else str(dst_port),
        protocol,
        str(frame_len),
    ]
    return base_event(
        source="wireshark",
        event_type="packet_summary",
        description=f"{protocol} packet {src_ip}:{src_port} -> {dst_ip}:{dst_port} ({frame_len} bytes)",
        raw_log=sep.join(fields),
        **overrides,
    )


def auth_event(user: str | None, result: str, **overrides: Any) -> dict[str, Any]:
    mitre = (
        [{"technique_id": "T1110", "technique_name": "Brute Force", "tactic": "Credential Access", "confidence": "medium"}]
        if result == "failure"
        else []
    )
    return base_event(
        source="authentication",
        event_type="auth_event",
        user=user,
        description=f"Authentication {result} via loginwindow",
        raw_log=json.dumps({"eventMessage": f"Authentication {result} for user {user}"}),
        mitre_mapping=mitre,
        **overrides,
    )


def zeek_dns_event(query: str, *, qtype: str = "A", **overrides: Any) -> dict[str, Any]:
    data = {"ts": 1785400000.0, "query": query, "qtype_name": qtype}
    return base_event(
        source="zeek",
        event_type="zeek_dns",
        description=f"Zeek DNS query: {query} (type {qtype})",
        raw_log=json.dumps(data),
        **overrides,
    )


def zeek_conn_event(
    orig_h: str, orig_p: int, resp_h: str, resp_p: int, *, orig_bytes: float = 1000, proto: str = "tcp", **overrides: Any
) -> dict[str, Any]:
    data = {
        "ts": 1785400000.0,
        "id": {"orig_h": orig_h, "orig_p": orig_p, "resp_h": resp_h, "resp_p": resp_p},
        "proto": proto,
        "orig_bytes": orig_bytes,
    }
    return base_event(
        source="zeek",
        event_type="zeek_conn",
        description=f"Zeek conn: {orig_h}:{orig_p} -> {resp_h}:{resp_p} proto={proto}",
        raw_log=json.dumps(data),
        **overrides,
    )
