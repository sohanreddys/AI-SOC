"""Turns a detection's raw `mitre_mapping` (technique_id/name/tactic/
confidence, already computed by `threat-detection-engine`) into a plain-
English narrative -- "why does this technique matter" -- for the analyst
and executive summaries to draw on.

Design decision — a small curated narrative table, not a call to the
full ATT&CK STIX corpus: the same reasoning `threat-detection-engine/
detection/mitre.py`'s own docstring gives for its curated technique
table (Phase 0's architecture already scopes a dedicated `mitre-mapper`
service backed by the full corpus for production -- see
`docs/FUTURE_SCOPE.md`). This service explains techniques this
project's own detection/behavior engines actually emit, covering the
same IDs that table does, plus a generic tactic-based fallback sentence
for any technique ID that isn't in the curated set -- so an unrecognized
ID still gets an honest, if generic, explanation instead of being
silently dropped.
"""

from __future__ import annotations

from .models import MitreExplanation

_NARRATIVES: dict[str, str] = {
    "T1046": "The attacker is systematically probing which network services are reachable and open — usually the reconnaissance step before choosing which exposed service to target next.",
    "T1547.011": "A file was written to a location macOS automatically runs at every login, without requiring the user to do anything further — a classic persistence mechanism that survives reboots and logouts.",
    "T1543.001": "A system-level (root-privileged) autostart entry was created — persistence with elevated privileges, surviving reboots and running before any user logs in.",
    "T1110": "Repeated authentication attempts against one or more accounts — either a brute-force guessing attack or a misconfigured client retrying with stale credentials.",
    "T1041": "Data is leaving the network over the same channel already being used for command-and-control — the attacker doesn't need a separate exfiltration path.",
    "T1105": "A tool or payload was pulled onto this host from outside the network — attackers frequently do this to stage a second-stage payload after initial access.",
    "T1036": "Something is disguising itself as a legitimate, trusted process or filename to avoid drawing attention from an analyst glancing at a process list.",
    "T1071": "Command-and-control traffic is riding over a standard application-layer protocol (HTTP, HTTPS, etc.) specifically to blend in with normal traffic and evade simple port-based detection.",
    "T1071.004": "Command-and-control instructions are being smuggled inside DNS queries/responses — DNS is rarely blocked outbound, making this a reliable evasion channel.",
    "T1048.003": "Data is leaving the network over a channel that isn't the attacker's usual command-and-control path, and isn't encrypted — often a fallback exfiltration method.",
    "T1548": "The attacker is trying to bypass a built-in privilege or permission control (e.g. macOS's authorization prompts) to gain higher-privileged access than the current session has.",
    "T1078": "A valid, legitimate account is being used to move within the environment — the most evasive form of lateral movement, since no exploit or malware signature is involved.",
    "T1053": "A scheduled task/cron entry was registered — a persistence and/or execution mechanism that runs on a timer without further attacker interaction.",
    "T1091": "Removable media (a USB device) was used — a way to move data or tooling onto/off a host without touching the network at all.",
}

_TACTIC_FALLBACK = (
    "This technique falls under the {tactic} tactic in the MITRE ATT&CK framework — "
    "no detailed narrative is curated for {technique_id} yet, but its tactic classification "
    "still places it in the attacker's overall progression."
)


def explain_mitre_mapping(mitre_mapping: list[dict]) -> list[MitreExplanation]:
    explanations = []
    for entry in mitre_mapping:
        technique_id = entry.get("technique_id", "")
        narrative = _NARRATIVES.get(
            technique_id,
            _TACTIC_FALLBACK.format(tactic=entry.get("tactic", "Unknown"), technique_id=technique_id or "this technique"),
        )
        explanations.append(
            MitreExplanation(
                technique_id=technique_id,
                technique_name=entry.get("technique_name", ""),
                tactic=entry.get("tactic", ""),
                confidence=entry.get("confidence", ""),
                narrative=narrative,
            )
        )
    return explanations
