"""Shared text heuristics used by more than one extractor.

Reimplements `log-normalization-engine/normalizer/mitre.py`'s
`extract_user_hint()` regex rather than importing it -- per-service
isolation convention (see `endpoint-telemetry-framework/FOLDER_STRUCTURE.md`),
and the collector event shape this service consumes (raw `data.message`
free text, no structured "acting user" field -- Unified Logging doesn't
carry one) is the exact same constraint that function was written for.
"""

from __future__ import annotations

import re

_USER_HINT_PATTERN = re.compile(r"\buser[:\s]+([\w.\-]+)", re.IGNORECASE)

_SUSPICIOUS_CMDLINE_MARKERS = (
    "curl", "wget", "base64 -d", "base64 --decode", "chmod +x", "nc -e", "/dev/tcp/",
)


def extract_user_hint(message: str | None) -> str | None:
    if not message:
        return None
    match = _USER_HINT_PATTERN.search(message)
    return match.group(1) if match else None


def is_suspicious_cmdline(cmdline: list[str] | None) -> bool:
    """A real, disclosed heuristic, not a claim of completeness: flags a
    handful of markers commonly seen in download-and-execute / reverse-
    shell one-liners (the same category `attack-simulator`'s intrusion-
    behavior scripts exercise). False negatives are expected -- this is
    one cheap signal among many a downstream model/rule would combine
    with others, not a standalone verdict.
    """
    if not cmdline:
        return False
    joined = " ".join(str(part) for part in cmdline).lower()
    return any(marker in joined for marker in _SUSPICIOUS_CMDLINE_MARKERS)
