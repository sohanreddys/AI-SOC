"""Privilege escalation: commands that grant elevated rights, not just use them.

Deliberately does *not* flag every `sudo` invocation — `sudo` is routine on
any development machine, and alerting on it would be muted within a day.
Instead this matches the specific command patterns that *create or extend*
privilege (adding an admin user, setuid bits, AppleScript's "with
administrator privileges" escalation) rather than merely exercising
privilege that was already granted.
"""

from __future__ import annotations

from typing import Any

from ..models import Severity, ThreatCategory
from ..rule_engine import Rule

_PRIV_ESC_KEYWORDS = (
    "dscl . -append",
    "dscl . -create",
    "sysadminctl -adduser",
    "with administrator privileges",
    "chmod +s",
    "chmod 4755",
    "chmod u+s",
)


def _cmdline_text(event: dict[str, Any]) -> str:
    process = event.get("process") or {}
    return " ".join(str(arg) for arg in (process.get("cmdline") or []))


def _is_privilege_escalation_command(event: dict[str, Any], structured: dict[str, Any]) -> bool:
    if event.get("source") != "process" or event.get("event_type") != "process_start":
        return False
    cmdline = _cmdline_text(event).lower()
    return any(keyword in cmdline for keyword in _PRIV_ESC_KEYWORDS)


def _describe_privilege_escalation_command(event: dict[str, Any], structured: dict[str, Any]) -> str:
    return f"Command pattern consistent with privilege escalation: {_cmdline_text(event)}"


RULES: list[Rule] = [
    Rule(
        rule_id="PRIVESC-001",
        title="Privilege-granting command executed",
        category=ThreatCategory.PRIVILEGE_ESCALATION,
        base_severity=Severity.HIGH,
        matcher=_is_privilege_escalation_command,
        describe=_describe_privilege_escalation_command,
    ),
]
