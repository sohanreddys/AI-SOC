"""Aggregates every rule module into one flat list for RuleEngine.

Adding an eleventh single-event detection: write the matcher/describe pair
in a new (or existing) module under this package, export it in that
module's `RULES` list, and add that list to `ALL_RULES` below. Nothing else
in the engine changes.
"""

from __future__ import annotations

from ..rule_engine import Rule
from .dns_tunneling import RULES as DNS_TUNNELING_RULES
from .malware_behavior import RULES as MALWARE_BEHAVIOR_RULES
from .persistence import RULES as PERSISTENCE_RULES
from .privilege_escalation import RULES as PRIVILEGE_ESCALATION_RULES
from .reverse_shell import RULES as REVERSE_SHELL_RULES
from .suspicious_download import RULES as SUSPICIOUS_DOWNLOAD_RULES

ALL_RULES: list[Rule] = [
    *PERSISTENCE_RULES,
    *SUSPICIOUS_DOWNLOAD_RULES,
    *REVERSE_SHELL_RULES,
    *MALWARE_BEHAVIOR_RULES,
    *PRIVILEGE_ESCALATION_RULES,
    *DNS_TUNNELING_RULES,
]

__all__ = ["ALL_RULES"]
