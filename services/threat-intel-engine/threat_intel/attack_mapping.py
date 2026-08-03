# Normalizes ATT&CK technique/tactic extraction across every source this
# engine talks to — each one encodes "this maps to ATT&CK technique
# T1566.001" in a completely different shape:
#
#   STIX          — an Attack Pattern SDO's `external_references` entry
#                    with `source_name: "mitre-attack"` (see stix.py's
#                    `attack_pattern_technique_id`) and `kill_chain_phases`
#                    for the tactic.
#   MISP           — a free-text galaxy tag string, e.g.
#                    `misp-galaxy:mitre-attack-pattern="Spearphishing
#                    Attachment - T1566.001"`.
#   OpenCTI        — an Attack-Pattern entity's `x_mitre_id` field plus
#                    `killChainPhases[].phase_name` for the tactic.
#   AlienVault OTX — a pulse's `attack_ids` array,
#                    `[{"id": "T1566", "name": "Phishing"}]`.
#
# Every extractor here converges on the same `AttackPatternRef` shape
# (context.py) regardless of source, so `correlation.py` and anything
# downstream never needs to know which wire format a technique reference
# originally came from.

from __future__ import annotations

import re
from typing import Any, Mapping

from .context import AttackPatternRef
from .stix import attack_pattern_technique_id

_TECHNIQUE_ID_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")


def from_stix_attack_pattern(obj: Mapping[str, Any], source: str) -> AttackPatternRef | None:
    technique_id = attack_pattern_technique_id(obj)
    if not technique_id:
        return None
    phases = obj.get("kill_chain_phases") or []
    tactic = ""
    for phase in phases:
        if isinstance(phase, dict) and phase.get("kill_chain_name") == "mitre-attack":
            tactic = str(phase.get("phase_name", "")).replace("-", " ").title()
            break
    return AttackPatternRef(
        technique_id=technique_id,
        technique_name=str(obj.get("name", "")),
        tactic=tactic,
        source=source,
    )


def from_misp_galaxy_tag(tag_name: str, source: str = "misp") -> AttackPatternRef | None:
    """MISP galaxy tags for MITRE ATT&CK look like
    `misp-galaxy:mitre-attack-pattern="Spearphishing Attachment -
    T1566.001"` — the technique ID is embedded in the free-text cluster
    value, not a separate field, so this extracts it with a regex rather
    than assuming a fixed delimiter position (real MISP galaxy cluster
    names vary in exactly how the ID is appended)."""
    if "mitre-attack" not in tag_name and "attack-pattern" not in tag_name:
        return None
    match = _TECHNIQUE_ID_RE.search(tag_name)
    if not match:
        return None
    technique_id = match.group(0)
    # The cluster value is usually `"<name> - T####"` inside the quotes.
    value_match = re.search(r'="([^"]*)"', tag_name)
    name = value_match.group(1).split(" - ")[0].strip() if value_match else ""
    return AttackPatternRef(technique_id=technique_id, technique_name=name, tactic="", source=source)


def from_opencti_attack_pattern(node: Mapping[str, Any], source: str = "opencti") -> AttackPatternRef | None:
    technique_id = node.get("x_mitre_id")
    if not isinstance(technique_id, str) or not technique_id:
        return None
    phases = node.get("killChainPhases") or []
    tactic = ""
    if phases:
        first = phases[0] if isinstance(phases, list) else None
        if isinstance(first, dict):
            tactic = str(first.get("phase_name", "")).replace("-", " ").title()
        elif isinstance(phases, dict):
            edges = phases.get("edges") or []
            if edges and isinstance(edges[0], dict):
                phase_node = edges[0].get("node", {})
                tactic = str(phase_node.get("phase_name", "")).replace("-", " ").title()
    return AttackPatternRef(technique_id=technique_id, technique_name=str(node.get("name", "")), tactic=tactic, source=source)


def from_otx_attack_ids(attack_ids: list[Any], source: str = "alienvault_otx") -> list[AttackPatternRef]:
    refs = []
    for entry in attack_ids or []:
        if not isinstance(entry, dict):
            continue
        technique_id = entry.get("id")
        if not isinstance(technique_id, str) or not _TECHNIQUE_ID_RE.fullmatch(technique_id):
            continue
        refs.append(
            AttackPatternRef(
                technique_id=technique_id,
                technique_name=str(entry.get("name") or entry.get("display_name") or ""),
                tactic="",
                source=source,
            )
        )
    return refs


def dedupe_attack_patterns(refs: list[AttackPatternRef]) -> list[AttackPatternRef]:
    """Same technique reported by multiple sources is kept once per
    (technique_id, source) pair — collapsing across sources entirely
    would hide genuine multi-source corroboration that `confidence.py`
    wants to see."""
    seen: set[tuple[str, str]] = set()
    out = []
    for ref in refs:
        key = (ref.technique_id, ref.source)
        if key not in seen:
            seen.add(key)
            out.append(ref)
    return out
