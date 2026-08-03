"""Lateral movement: a successful login immediately following several failures.

Honest scope limitation, stated rather than hidden: true lateral movement
(an attacker moving host-to-host) can't be directly observed from one
host's local telemetry — this pipeline has no visibility into *other*
hosts. What's actually detectable here is the local precursor pattern real
lateral movement almost always produces on the host being moved *into*:
a credential apparently being guessed (several failures), then apparently
found (a success) — the same "valid accounts obtained through attack"
signal T1078 describes, observed from the target side.

Depends on Phase 3's username extraction, which is itself a best-effort
regex over free-text log messages (see
normalization-engine/normalizer/mitre.py's `extract_user_hint` docstring) —
when `user` is `None` on the relevant auth events, this detector has no key
to group by and won't fire. That's a real, disclosed gap, not silently
papered over.
"""

from __future__ import annotations

from typing import Any

from ..behavior_engine import BehaviorDetector, BehaviorMatch, WindowEntry
from ..models import Severity, ThreatCategory

_MIN_PRIOR_FAILURES = 3


class LateralMovementDetector(BehaviorDetector):
    behavior_id = "BEHAVIOR-LATERAL-001"
    title = "Successful login after multiple failures"
    category = ThreatCategory.LATERAL_MOVEMENT
    base_severity = Severity.HIGH
    window_seconds = 180.0
    cooldown_seconds = 600.0

    def extract_key(self, event: dict[str, Any], structured: dict[str, Any]) -> str | None:
        if event.get("source") != "authentication":
            return None
        user = event.get("user")
        if not user:
            return None
        return f"{event.get('host', '?')}|{user}"

    def extract_value(self, event: dict[str, Any], structured: dict[str, Any]) -> Any:
        is_failure = any(m.get("technique_id") == "T1110" for m in (event.get("mitre_mapping") or []))
        if is_failure:
            return "failure"
        if "success" in (event.get("description") or "").lower():
            return "success"
        return None

    def check(self, key: str, entries: list[WindowEntry]) -> BehaviorMatch | None:
        if not entries or entries[-1].value != "success":
            return None
        prior_failures = [e for e in entries[:-1] if e.value == "failure"]
        if len(prior_failures) < _MIN_PRIOR_FAILURES:
            return None
        user = key.split("|", 1)[-1]
        description = (
            f"Successful login for '{user}' followed {len(prior_failures)} failed attempts within "
            f"{self.window_seconds:.0f}s — possible use of a guessed or compromised credential."
        )
        return BehaviorMatch(description=description, evidence_events=[e.event for e in prior_failures] + [entries[-1].event])
