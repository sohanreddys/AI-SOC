"""MITRE ATT&CK technique table for this engine's ten threat categories.

Design decision — a per-category constant, not a per-rule literal: every
rule and behavior detector in this engine detects exactly one thing, so
its MITRE mapping is fixed at authoring time, not computed from event
content the way Phase 3's lightweight heuristic mapper had to (it maps
*any* event, so its rules pattern-match on content). Here, a port-scan
detector firing always means T1046 — there's no ambiguity to resolve, so
the mapping is just a lookup table indexed by category, with one category
(malware_behavior) needing multiple techniques since "malware behavior" is
intentionally a catch-all for a few distinct masquerading/dropper patterns.

This is a deliberately small, curated set — the same reasoning as Phase 3's
`mitre.py`: the Phase 0 architecture already scopes a dedicated
`mitre-mapper` service backed by the full ATT&CK STIX corpus for
production. A detection engine that only ever fires ten kinds of alerts
only needs ten (or a few more, for sub-techniques) real entries.
"""

from __future__ import annotations

from .models import MitreTechnique, ThreatCategory

TECHNIQUES: dict[ThreatCategory, list[MitreTechnique]] = {
    ThreatCategory.PORT_SCANNING: [
        MitreTechnique("T1046", "Network Service Discovery", "Discovery", "medium"),
    ],
    ThreatCategory.PERSISTENCE: [
        MitreTechnique(
            "T1547.011", "Boot or Logon Autostart Execution: Plist Modification", "Persistence", "high"
        ),
        MitreTechnique(
            "T1543.001", "Create or Modify System Process: Launch Agent", "Persistence", "high"
        ),
    ],
    ThreatCategory.CREDENTIAL_ATTACK: [
        MitreTechnique("T1110", "Brute Force", "Credential Access", "medium"),
    ],
    ThreatCategory.DATA_EXFILTRATION: [
        MitreTechnique("T1041", "Exfiltration Over C2 Channel", "Exfiltration", "medium"),
    ],
    ThreatCategory.SUSPICIOUS_DOWNLOAD: [
        MitreTechnique("T1105", "Ingress Tool Transfer", "Command and Control", "medium"),
    ],
    ThreatCategory.MALWARE_BEHAVIOR: [
        MitreTechnique("T1036", "Masquerading", "Defense Evasion", "medium"),
        MitreTechnique("T1105", "Ingress Tool Transfer", "Command and Control", "medium"),
    ],
    ThreatCategory.REVERSE_SHELL: [
        MitreTechnique(
            "T1059.004", "Command and Scripting Interpreter: Unix Shell", "Execution", "high"
        ),
        MitreTechnique("T1071", "Application Layer Protocol", "Command and Control", "medium"),
    ],
    ThreatCategory.DNS_TUNNELING: [
        MitreTechnique("T1071.004", "Application Layer Protocol: DNS", "Command and Control", "medium"),
        MitreTechnique("T1048.003", "Exfiltration Over Unencrypted Non-C2 Protocol", "Exfiltration", "low"),
    ],
    ThreatCategory.PRIVILEGE_ESCALATION: [
        MitreTechnique("T1548", "Abuse Elevation Control Mechanism", "Privilege Escalation", "medium"),
    ],
    ThreatCategory.LATERAL_MOVEMENT: [
        MitreTechnique("T1078", "Valid Accounts", "Lateral Movement", "medium"),
    ],
}


def techniques_for(category: ThreatCategory) -> list[MitreTechnique]:
    return list(TECHNIQUES.get(category, []))
