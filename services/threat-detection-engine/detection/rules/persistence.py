"""Persistence: something wrote to, or ran from, a location macOS auto-runs.

Single-event by design: a file landing in LaunchAgents/LaunchDaemons is
worth flagging the moment it happens — waiting to see if it recurs (a
behavior-engine concern) would just be slower for no better signal. Real
LaunchAgents/LaunchDaemons churn is genuinely rare on a normal machine,
which is exactly why this is a comparatively low-noise rule to run always-on.
"""

from __future__ import annotations

from typing import Any

from ..models import Severity, ThreatCategory
from ..rule_engine import Rule

_PERSISTENCE_PATH_MARKERS = ("LaunchAgents", "LaunchDaemons", "StartupItems")


def _is_persistence_file_write(event: dict[str, Any], structured: dict[str, Any]) -> bool:
    if event.get("source") != "file" or event.get("event_type") not in {"file_created", "file_modified"}:
        return False
    path = structured.get("path") or ""
    return any(marker in path for marker in _PERSISTENCE_PATH_MARKERS)


def _describe_persistence_file_write(event: dict[str, Any], structured: dict[str, Any]) -> str:
    path = structured.get("path", "unknown path")
    return (
        f"A file was written to a persistence location: {path}. "
        "Items here run automatically at login/boot without further user action."
    )


def _is_persistence_process_exec(event: dict[str, Any], structured: dict[str, Any]) -> bool:
    if event.get("source") != "process" or event.get("event_type") != "process_start":
        return False
    exe = (event.get("process") or {}).get("exe") or ""
    return any(marker in exe for marker in _PERSISTENCE_PATH_MARKERS)


def _describe_persistence_process_exec(event: dict[str, Any], structured: dict[str, Any]) -> str:
    process = event.get("process") or {}
    return f"Process '{process.get('name')}' executed from a persistence location: {process.get('exe')}"


RULES: list[Rule] = [
    Rule(
        rule_id="PERSIST-001",
        title="File written to LaunchAgents/LaunchDaemons",
        category=ThreatCategory.PERSISTENCE,
        base_severity=Severity.MEDIUM,
        matcher=_is_persistence_file_write,
        describe=_describe_persistence_file_write,
    ),
    Rule(
        rule_id="PERSIST-002",
        title="Process executing from a persistence location",
        category=ThreatCategory.PERSISTENCE,
        base_severity=Severity.MEDIUM,
        matcher=_is_persistence_process_exec,
        describe=_describe_persistence_process_exec,
    ),
]
