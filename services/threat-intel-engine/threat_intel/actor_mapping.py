# Normalizes threat-actor and campaign extraction across every source,
# the same "one shape out, many wire formats in" pattern attack_mapping.py
# uses for ATT&CK:
#
#   STIX          — `threat-actor` and `campaign` SDOs, with real
#                    `name`/`aliases`/`description` fields.
#   MISP          — galaxy tags (`misp-galaxy:threat-actor="APT28"`,
#                    `misp-galaxy:mitre-intrusion-set="APT28 - G0007"`) or
#                    a Campaign-tagged galaxy cluster.
#   OpenCTI       — `Intrusion-Set` entities (OpenCTI's grouping for
#                    threat-actor-like activity clusters) and `Campaign`
#                    entities, both with `name`/`aliases`.
#   AlienVault OTX — a pulse's plain-text `adversary` field, when non-empty.
#
# Design decision — a small curated alias table for a handful of
# well-known groups (APT28/Fancy Bear, APT29/Cozy Bear, Lazarus Group),
# not a general alias-resolution engine: real threat-actor naming has no
# canonical registry (different vendors name the same group differently,
# sometimes disputed), so full alias unification is a genuinely hard,
# ongoing curation problem outside this project's scope. What's here
# augments a source's own reported aliases with a few widely-recognized
# cross-vendor mappings — a real, useful, honestly partial addition, the
# same "curated table, not the full taxonomy" posture
# `explainable-ai/mitre_explainer.py` already takes for ATT&CK narratives.

from __future__ import annotations

import re
from typing import Any, Mapping

from .context import Campaign, ThreatActor

# A small, curated cross-vendor alias table for widely-known groups --
# not exhaustive, documented as such above.
_KNOWN_ACTOR_ALIASES: dict[str, tuple[str, ...]] = {
    "apt28": ("Fancy Bear", "Sofacy", "Sednit", "STRONTIUM"),
    "apt29": ("Cozy Bear", "The Dukes", "NOBELIUM"),
    "lazarus group": ("Hidden Cobra", "APT38", "Zinc"),
    "fin7": ("Carbanak Group",),
}


def known_aliases_for(name: str) -> tuple[str, ...]:
    return _KNOWN_ACTOR_ALIASES.get(name.strip().lower(), ())


def from_stix_threat_actor(obj: Mapping[str, Any], source: str) -> ThreatActor | None:
    name = obj.get("name")
    if not isinstance(name, str) or not name:
        return None
    aliases = tuple(a for a in (obj.get("aliases") or []) if isinstance(a, str))
    return ThreatActor(
        name=name,
        aliases=aliases or known_aliases_for(name),
        source=source,
        description=str(obj.get("description", "")),
        confidence=_as_float(obj.get("confidence")),
    )


def from_stix_campaign(obj: Mapping[str, Any], source: str) -> Campaign | None:
    name = obj.get("name")
    if not isinstance(name, str) or not name:
        return None
    aliases = tuple(a for a in (obj.get("aliases") or []) if isinstance(a, str))
    return Campaign(
        name=name,
        aliases=aliases,
        source=source,
        description=str(obj.get("description", "")),
        first_seen=obj.get("first_seen"),
        last_seen=obj.get("last_seen"),
        confidence=_as_float(obj.get("confidence")),
    )


_MISP_ACTOR_GALAXY_RE = re.compile(r'misp-galaxy:(?:threat-actor|mitre-intrusion-set)="([^"]+)"')
_MISP_CAMPAIGN_GALAXY_RE = re.compile(r'misp-galaxy:(?:campaign|mitre-enterprise-attack-campaign)="([^"]+)"')


def from_misp_galaxy_tag(tag_name: str, source: str = "misp") -> ThreatActor | Campaign | None:
    actor_match = _MISP_ACTOR_GALAXY_RE.search(tag_name)
    if actor_match:
        raw_name = actor_match.group(1)
        name = raw_name.split(" - ")[0].strip()
        return ThreatActor(name=name, aliases=known_aliases_for(name), source=source)
    campaign_match = _MISP_CAMPAIGN_GALAXY_RE.search(tag_name)
    if campaign_match:
        raw_name = campaign_match.group(1)
        name = raw_name.split(" - ")[0].strip()
        return Campaign(name=name, aliases=(), source=source)
    return None


def from_opencti_intrusion_set(node: Mapping[str, Any], source: str = "opencti") -> ThreatActor | None:
    name = node.get("name")
    if not isinstance(name, str) or not name:
        return None
    aliases = tuple(a for a in (node.get("aliases") or []) if isinstance(a, str))
    return ThreatActor(
        name=name,
        aliases=aliases or known_aliases_for(name),
        source=source,
        description=str(node.get("description", "")),
        confidence=_as_float(node.get("confidence")),
    )


def from_opencti_campaign(node: Mapping[str, Any], source: str = "opencti") -> Campaign | None:
    name = node.get("name")
    if not isinstance(name, str) or not name:
        return None
    aliases = tuple(a for a in (node.get("aliases") or []) if isinstance(a, str))
    return Campaign(
        name=name,
        aliases=aliases,
        source=source,
        description=str(node.get("description", "")),
        first_seen=node.get("first_seen"),
        last_seen=node.get("last_seen"),
        confidence=_as_float(node.get("confidence")),
    )


def from_otx_adversary(adversary: Any, source: str = "alienvault_otx") -> ThreatActor | None:
    if not isinstance(adversary, str) or not adversary.strip():
        return None
    name = adversary.strip()
    return ThreatActor(name=name, aliases=known_aliases_for(name), source=source)


def _as_float(value: Any) -> float | None:
    if isinstance(value, (int, float)):
        return float(value)
    return None
