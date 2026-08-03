"""Credential attacks: repeated authentication failures for one (host, user).

Design decision — failure detection reuses Phase 3's own MITRE mapping
instead of re-deriving it from text: Phase 3's `AuthLogNormalizer` already
tags every failed-authentication event with T1110 (Brute Force) in its own
`mitre_mapping` (see normalization-engine/normalizer/mitre.py's
`for_auth()`). Checking `mitre_mapping` for T1110 rather than re-matching
the description string for "fail"/"denied"/etc. means this detector trusts
the upstream layer's own classification instead of duplicating — and
potentially disagreeing with — it.
"""

from __future__ import annotations

from typing import Any

from ..behavior_engine import BehaviorDetector, BehaviorMatch, WindowEntry
from ..models import Severity, ThreatCategory

_FAILURE_THRESHOLD = 5
_EVIDENCE_LIMIT = 20


class CredentialAttackDetector(BehaviorDetector):
    behavior_id = "BEHAVIOR-CREDATTACK-001"
    title = "Repeated authentication failures"
    category = ThreatCategory.CREDENTIAL_ATTACK
    base_severity = Severity.MEDIUM
    window_seconds = 120.0
    cooldown_seconds = 300.0

    def extract_key(self, event: dict[str, Any], structured: dict[str, Any]) -> str | None:
        if event.get("source") != "authentication":
            return None
        return f"{event.get('host', '?')}|{event.get('user') or 'unknown-user'}"

    def extract_value(self, event: dict[str, Any], structured: dict[str, Any]) -> Any:
        is_failure = any(m.get("technique_id") == "T1110" for m in (event.get("mitre_mapping") or []))
        return "failure" if is_failure else None

    def check(self, key: str, entries: list[WindowEntry]) -> BehaviorMatch | None:
        failures = [e for e in entries if e.value == "failure"]
        if len(failures) < _FAILURE_THRESHOLD:
            return None
        description = (
            f"{len(failures)} authentication failures for {key} within {self.window_seconds:.0f}s "
            "— consistent with a brute-force or credential-stuffing attempt."
        )
        return BehaviorMatch(description=description, evidence_events=[e.event for e in failures[-_EVIDENCE_LIMIT:]])
