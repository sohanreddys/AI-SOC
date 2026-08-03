"""Suspicious downloads: curl/wget pulling something that looks executable.

Scoped deliberately narrow — "curl was run" is not a finding (curl runs
constantly on any real machine); "curl saved something with a script/
installer extension, or into a world-writable temp directory" is. That
narrowing is what keeps this rule usable instead of a name every developer
mutes on day one. Piping a download straight into a shell for immediate
execution is a related but distinct, more dangerous pattern — that's
`reverse_shell.py`'s `REVSHELL-003`, not duplicated here.
"""

from __future__ import annotations

from typing import Any

from ..models import Severity, ThreatCategory
from ..rule_engine import Rule

_DOWNLOAD_BINARIES = {"curl", "wget"}
_RISKY_EXTENSIONS = (".sh", ".py", ".command", ".pkg", ".dmg", ".app", ".scpt")
_RISKY_DEST_DIRS = ("/tmp/", "/var/tmp/", "/private/tmp/")


def _cmdline_text(event: dict[str, Any]) -> str:
    process = event.get("process") or {}
    return " ".join(str(arg) for arg in (process.get("cmdline") or []))


def _is_suspicious_download(event: dict[str, Any], structured: dict[str, Any]) -> bool:
    if event.get("source") != "process" or event.get("event_type") != "process_start":
        return False
    name = ((event.get("process") or {}).get("name") or "").lower()
    if name not in _DOWNLOAD_BINARIES:
        return False
    cmdline = _cmdline_text(event).lower()
    return any(ext in cmdline for ext in _RISKY_EXTENSIONS) or any(d in cmdline for d in _RISKY_DEST_DIRS)


def _describe_suspicious_download(event: dict[str, Any], structured: dict[str, Any]) -> str:
    name = (event.get("process") or {}).get("name")
    return f"'{name}' downloaded a file matching a risky extension or destination: {_cmdline_text(event)}"


RULES: list[Rule] = [
    Rule(
        rule_id="DOWNLOAD-001",
        title="Suspicious download of a script/installer",
        category=ThreatCategory.SUSPICIOUS_DOWNLOAD,
        base_severity=Severity.MEDIUM,
        matcher=_is_suspicious_download,
        describe=_describe_suspicious_download,
    ),
]
