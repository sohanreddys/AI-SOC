"""Rule-based MITRE ATT&CK mapping.

Design decision — a curated table of ~20 macOS-relevant techniques, not the
full ATT&CK STIX bundle: the Phase 0 architecture already scopes a dedicated
`mitre-mapper` service backed by the full STIX 2.1 corpus for the production
system. Duplicating that here would mean either vendoring a multi-megabyte
STIX file into a normalization engine that only needs ~20 of its ~600
techniques, or adding a network dependency to what should be a fast, offline
transform. A small, explicit, macOS-and-this-project-relevant table is more
honest about what's actually implemented, and is trivially extended — one
`MitreTechnique(...)` line per new technique.

Design decision — one `for_<category>()` method per source category, not one
giant `match event_type: case ...` dispatcher: it means a rule added for
Zeek DNS can't accidentally reference a field only process events have, and
it means the "scalable" claim is concrete — supporting an 8th, 9th, 10th log
source later means adding one more `for_x()` method to this file (and one
parser class), never touching the seven that already exist.

Design decision — every rule is stateless and pattern-based (keyword/path/
port matching over a single event), not a statistical or sequence model.
That is a deliberate scope boundary, not an oversight: multi-event
correlation (five failed logins in ninety seconds; a LaunchAgent write
followed by a network beacon from the same PID) is the Incident Manager and
ML Anomaly Service's job per the Phase 0 architecture, both of which see the
whole event stream over time. A per-event normalizer only ever sees one
event — asking it to detect a *pattern across* events would mean secretly
smuggling cross-event state into a component this pipeline explicitly keeps
stateless and horizontally scalable (any instance can normalize any event,
independently, in any order).

Design decision — confidence is attached to every match and deliberately
conservative: "low" for anything that could plausibly be legitimate
(software update pulling from an unfamiliar CDN, a self-signed internal
cert), "high" only for patterns that are hard to justify innocently (a
piped `curl | bash`, a listener on a classic reverse-shell port). This
confidence value is not decorative — `risk.py` uses it directly to size the
score bump, so an overconfident rule would silently inflate risk scores
across the board.
"""

from __future__ import annotations

import re
from typing import Any

from .models import MitreTechnique

# --- keyword / pattern tables -------------------------------------------

_SHELL_PIPE_PATTERN = re.compile(r"(curl|wget)\b.*\|\s*(bash|sh|zsh)\b", re.IGNORECASE)
_REVERSE_SHELL_BINARIES = {"nc", "ncat", "netcat", "socat"}
_SCRIPTING_INTERPRETERS = {"osascript", "python", "python3", "perl", "ruby", "php"}
_DEFENSE_EVASION_KEYWORDS = ("csrutil disable", "spctl --master-disable", "codesign --remove-signature")

_PERSISTENCE_PATH_MARKERS = ("LaunchAgents", "LaunchDaemons")
_HOSTS_FILE_MARKER = "/etc/hosts"

_REVERSE_SHELL_PORTS = {4444, 1337, 31337, 6666, 8081}
_INSECURE_MGMT_PORTS = {23: "Telnet", 21: "FTP"}

_SUSPICIOUS_TLDS = {"tk", "ml", "ga", "cf", "gq", "xyz", "top", "work", "click"}
_AUTH_FAILURE_KEYWORDS = ("fail", "failed", "denied", "incorrect")

_USER_HINT_PATTERN = re.compile(r"\buser[:\s]+([\w.\-]+)", re.IGNORECASE)


def extract_user_hint(message: str | None) -> str | None:
    """Best-effort username extraction from a free-text log message.

    Unified Logging's ndjson output does not carry a structured "acting
    user" field the way an audit framework like Linux's auditd does — the
    username, if present at all, is embedded in prose
    ("Authentication succeeded for user sohan"). This is a heuristic, not a
    guarantee: it returns None (not a wrong guess) whenever the pattern
    doesn't match, which callers treat the same as "unknown."
    """
    if not message:
        return None
    match = _USER_HINT_PATTERN.search(message)
    return match.group(1) if match else None


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    import math

    counts: dict[str, int] = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(s)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _looks_like_dga(domain: str) -> bool:
    """High-entropy subdomain is a weak but real DGA (domain generation
    algorithm) indicator — a heuristic threshold (>3.3 bits/char over an
    8+ char label), not a classifier. False positives (long legit hashes in
    CDN hostnames) are expected and why this rule's confidence is "low."
    """
    label = domain.split(".")[0]
    return len(label) >= 8 and _shannon_entropy(label) > 3.3


class MitreMapper:
    # --- system / unified log --------------------------------------------
    def for_system(self, data: dict[str, Any]) -> list[MitreTechnique]:
        message = (data.get("message") or "").lower()
        hits: list[MitreTechnique] = []
        if any(marker in message for marker in _DEFENSE_EVASION_KEYWORDS):
            hits.append(
                MitreTechnique(
                    "T1562.001",
                    "Impair Defenses: Disable or Modify Tools",
                    "Defense Evasion",
                    "high",
                )
            )
        return hits

    # --- authentication ----------------------------------------------------
    def for_auth(self, data: dict[str, Any]) -> list[MitreTechnique]:
        result = (data.get("result") or "").lower()
        message = (data.get("message") or "").lower()
        if result == "failure" or any(k in message for k in _AUTH_FAILURE_KEYWORDS):
            return [MitreTechnique("T1110", "Brute Force", "Credential Access", "medium")]
        return []

    # --- process -------------------------------------------------------------
    def for_process(self, data: dict[str, Any]) -> list[MitreTechnique]:
        name = (data.get("name") or "").lower()
        exe = (data.get("exe") or "")
        cmdline = " ".join(data.get("cmdline") or [])
        hits: list[MitreTechnique] = []

        if _SHELL_PIPE_PATTERN.search(cmdline):
            hits.append(
                MitreTechnique(
                    "T1059.004", "Command and Scripting Interpreter: Unix Shell", "Execution", "high"
                )
            )
        if name in _REVERSE_SHELL_BINARIES:
            hits.append(
                MitreTechnique(
                    "T1059.004", "Command and Scripting Interpreter: Unix Shell", "Execution", "medium"
                )
            )
        if name in _SCRIPTING_INTERPRETERS and name != "osascript":
            hits.append(
                MitreTechnique("T1059", "Command and Scripting Interpreter", "Execution", "low")
            )
        if name == "osascript":
            hits.append(
                MitreTechnique(
                    "T1059.002", "Command and Scripting Interpreter: AppleScript", "Execution", "low"
                )
            )
        if any(marker in exe for marker in _PERSISTENCE_PATH_MARKERS):
            hits.append(
                MitreTechnique(
                    "T1543.001",
                    "Create or Modify System Process: Launch Agent",
                    "Persistence",
                    "high",
                )
            )
        return hits

    # --- network (psutil connections) ----------------------------------------
    def for_network(self, data: dict[str, Any]) -> list[MitreTechnique]:
        remote = data.get("remote_address") or ""
        hits: list[MitreTechnique] = []
        port = _extract_port(remote)
        if port in _REVERSE_SHELL_PORTS:
            hits.append(
                MitreTechnique(
                    "T1071",
                    "Application Layer Protocol",
                    "Command and Control",
                    "high",
                )
            )
        return hits

    # --- wireshark / tshark packet summaries ---------------------------------
    def for_wireshark(self, data: dict[str, Any]) -> list[MitreTechnique]:
        dst_port = data.get("dst_port")
        hits: list[MitreTechnique] = []
        if dst_port in _INSECURE_MGMT_PORTS:
            hits.append(
                MitreTechnique(
                    "T1021",
                    f"Remote Services (cleartext {_INSECURE_MGMT_PORTS[dst_port]})",
                    "Lateral Movement",
                    "low",
                )
            )
        if dst_port in _REVERSE_SHELL_PORTS:
            hits.append(
                MitreTechnique("T1071", "Application Layer Protocol", "Command and Control", "medium")
            )
        return hits

    # --- zeek: one method per log type, same reasoning as file-per-source ---
    def for_zeek_conn(self, data: dict[str, Any]) -> list[MitreTechnique]:
        hits: list[MitreTechnique] = []
        resp_bytes = _as_number(data.get("resp_bytes"))
        orig_bytes = _as_number(data.get("orig_bytes"))
        if orig_bytes is not None and orig_bytes > 50_000_000:
            hits.append(
                MitreTechnique(
                    "T1041",
                    "Exfiltration Over C2 Channel",
                    "Exfiltration",
                    "low",
                )
            )
        return hits

    def for_zeek_dns(self, data: dict[str, Any]) -> list[MitreTechnique]:
        query = (data.get("query") or "").lower()
        if not query:
            return []
        tld = query.rstrip(".").split(".")[-1] if "." in query else ""
        hits: list[MitreTechnique] = []
        if tld in _SUSPICIOUS_TLDS:
            hits.append(
                MitreTechnique("T1071.004", "Application Layer Protocol: DNS", "Command and Control", "low")
            )
        if _looks_like_dga(query):
            hits.append(
                MitreTechnique(
                    "T1568.002",
                    "Dynamic Resolution: Domain Generation Algorithms",
                    "Command and Control",
                    "low",
                )
            )
        return hits

    def for_zeek_http(self, data: dict[str, Any]) -> list[MitreTechnique]:
        user_agent = (data.get("user_agent") or "")
        hits: list[MitreTechnique] = []
        if user_agent.strip() == "":
            hits.append(
                MitreTechnique("T1105", "Ingress Tool Transfer", "Command and Control", "low")
            )
        return hits

    def for_zeek_ssl(self, data: dict[str, Any]) -> list[MitreTechnique]:
        validation_status = (data.get("validation_status") or "").lower()
        hits: list[MitreTechnique] = []
        if validation_status and validation_status != "ok":
            hits.append(
                MitreTechnique(
                    "T1573", "Encrypted Channel", "Command and Control", "low"
                )
            )
        return hits

    # --- filesystem ------------------------------------------------------------
    def for_file(self, data: dict[str, Any]) -> list[MitreTechnique]:
        path = data.get("path") or ""
        hits: list[MitreTechnique] = []
        if any(marker in path for marker in _PERSISTENCE_PATH_MARKERS):
            hits.append(
                MitreTechnique(
                    "T1547.011",
                    "Boot or Logon Autostart Execution: Plist Modification",
                    "Persistence",
                    "high",
                )
            )
        if _HOSTS_FILE_MARKER in path:
            # No single ATT&CK technique cleanly names "/etc/hosts tampering"
            # — this is the closest reasonable fit, flagged low-confidence
            # rather than forced into a technique that doesn't quite match.
            # Documenting that honestly beats a falsely-precise mapping.
            hits.append(
                MitreTechnique(
                    "T1565.001", "Data Manipulation: Stored Data Manipulation", "Impact", "low"
                )
            )
        return hits

    # --- crash reports -----------------------------------------------------------
    def for_crash(self, data: dict[str, Any]) -> list[MitreTechnique]:
        if data.get("exception_type"):
            # Weak, correlation-dependent signal by design — see module
            # docstring on why this stays low confidence on its own.
            return [
                MitreTechnique(
                    "T1203", "Exploitation for Client Execution", "Execution", "low"
                )
            ]
        return []


def _extract_port(address: str) -> int | None:
    if ":" not in address:
        return None
    try:
        return int(address.rsplit(":", 1)[-1])
    except ValueError:
        return None


def _as_number(value: Any) -> float | None:
    if value is None:
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None
