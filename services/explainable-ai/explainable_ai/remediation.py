"""Curated, specific remediation steps keyed by
`threat-detection-engine`'s real 10 threat categories (see
`detection/models.py`'s `ThreatCategory` enum) -- reimplemented as a
lookup here, not derived from the detection itself, since "what should
an analyst actually do" is domain knowledge no model or statistic in
this pipeline computes; it has to be authored.

Design decision — steps are ordered by priority (contain first,
investigate second, harden last), the standard incident-response
triage order: an unordered bullet list reads as "do all of this
eventually," a prioritized list reads as "do this first" — the
distinction matters when an analyst has five minutes, not fifty.
"""

from __future__ import annotations

from .models import RemediationStep

_REMEDIATION_BY_CATEGORY: dict[str, list[tuple[str, str]]] = {
    "persistence": [
        ("Remove the persistence artifact", "Delete or disable the LaunchAgent/LaunchDaemon plist named in the evidence — it will keep re-running on every login/boot until it's removed."),
        ("Identify what it launches", "Inspect the plist's ProgramArguments/Program key and treat that binary as compromised until proven otherwise."),
        ("Check for related process activity", "Look for process executions matching that same binary path — a successful persistence mechanism is usually paired with at least one real execution."),
        ("Audit the writing process", "Determine what created the plist (parent process, user, timestamp) to find the actual initial-access vector."),
    ],
    "credential_attack": [
        ("Lock or reset the targeted account", "If failures are concentrated on one account, lock it and force a password reset before the attacker succeeds."),
        ("Check for a successful login among the failures", "A brute-force attempt that eventually succeeds is far more urgent than one that's still failing."),
        ("Rate-limit or block the source", "If the attempts originate from one host/IP, block it at the network layer while investigating."),
        ("Review recent successful logins for that account", "Confirm no prior successful compromise before this burst of attempts."),
    ],
    "port_scanning": [
        ("Identify the scanning source", "Confirm whether the source host is expected to be doing this (an authorized vulnerability scanner) or not."),
        ("Check what ports were touched", "Cross-reference scanned ports against services actually running on the target — a scan that found an open, vulnerable service is more urgent than one that found nothing."),
        ("Watch for follow-up connection attempts", "Reconnaissance is usually followed by an actual connection attempt to whatever was found open."),
    ],
    "data_exfiltration": [
        ("Contain the connection", "Block the destination IP/domain at the network layer immediately — this category means data may already be leaving."),
        ("Identify what data was accessible", "Determine what the source process/user had read access to in the window before this alert."),
        ("Preserve evidence", "Capture the connection's full context (process, user, destination, volume) before any remediation step that might reset state."),
    ],
    "suspicious_download": [
        ("Quarantine the downloaded file", "Isolate it before it's executed, if it hasn't been already."),
        ("Check for execution", "Look for a process_start event matching the downloaded file's path shortly after the download."),
        ("Verify the source", "Confirm whether the download's source domain/IP has any legitimate business reason to be contacted from this host."),
    ],
    "malware_behavior": [
        ("Isolate the host", "Malware-behavior detections (masquerading, dropper-then-beacon patterns) warrant network isolation while investigating."),
        ("Capture a forensic snapshot", "Preserve running-process and file-system state before any remediation that would disturb it."),
        ("Identify the masquerading target", "Determine what legitimate process/file this is impersonating, and check for the real one's integrity."),
    ],
    "reverse_shell": [
        ("Kill the process immediately", "A reverse shell is active, interactive attacker access — terminate the process and sever the connection without waiting."),
        ("Block the remote endpoint", "Prevent reconnection at the network layer."),
        ("Assume the host is compromised", "Treat this host as fully compromised — a reverse shell means arbitrary command execution already happened."),
    ],
    "dns_tunneling": [
        ("Block the queried domain", "The domain is very likely attacker-controlled infrastructure — block it at the DNS/firewall layer."),
        ("Identify the tunneling process", "Determine which process issued the queries; that process is the actual compromised component."),
        ("Estimate data volume", "DNS tunneling throughput is low but non-zero — estimate how much data may have moved through it."),
    ],
    "privilege_escalation": [
        ("Verify the escalation's legitimacy", "Confirm whether the user/process had a legitimate reason to elevate privileges at this moment."),
        ("Review what ran with elevated privileges afterward", "The escalation itself is rarely the end goal — check what it was used to do."),
        ("Reset credentials if illegitimate", "If the escalation wasn't authorized, treat the account's credentials as compromised."),
    ],
    "lateral_movement": [
        ("Identify the account in use", "Valid-account lateral movement means a real credential is compromised — identify which one."),
        ("Map the movement path", "Determine source and destination hosts to understand how far the attacker has moved."),
        ("Reset the account and audit its access", "Rotate the credential and review everything that account touched."),
    ],
}

_GENERIC_STEPS: list[tuple[str, str]] = [
    ("Review the raw evidence", "Confirm the detection against the underlying event(s) before taking action — no category-specific playbook is curated for this detection's category yet."),
    ("Escalate if severity is high or critical", "Route to a senior analyst if the automated severity/risk score is elevated."),
]


def get_remediation(category: str) -> list[RemediationStep]:
    steps = _REMEDIATION_BY_CATEGORY.get(category, _GENERIC_STEPS)
    return [RemediationStep(priority=i + 1, action=action, rationale=rationale) for i, (action, rationale) in enumerate(steps)]
