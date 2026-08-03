# Real STIX 2.1 (https://docs.oasis-open.org/cti/stix/v2.1/) object
# construction and parsing — the interchange format both TAXII servers
# and MISP's STIX export speak, so this module is the one place either
# integration needs to understand STIX shape, not duplicated in both
# providers.
#
# Design decision — a documented, real subset of STIX Patterning, not the
# full grammar: STIX 2.1's patterning language supports arbitrary boolean
# comparison expressions, observation-expression operators (FOLLOWEDBY,
# WITHIN), and qualifiers. Real-world Indicator SDOs from TAXII feeds and
# MISP's STIX export overwhelmingly emit one shape — a single
# `[object-type:property = 'value']` comparison — because that's what a
# single IOC naturally compiles to. `parse_stix_pattern()` handles exactly
# that shape for the five SCO types this project's own `IndicatorType`
# covers (ipv4-addr, ipv6-addr, domain-name, url, file hashes), and
# returns `None` — not a guess, not a crash — for anything more complex,
# the same "real, not aspirational" posture
# `detection-engineering-platform/sigma_parser.py` documents for its own
# scoped grammar subset.
#
# Design decision — SDOs are built and parsed as plain dicts, not a
# dataclass-per-object-type hierarchy: this module's job is translating
# between this project's `Indicator`/`context.py` types and STIX JSON on
# the wire, not re-implementing a full STIX object model with every
# optional property STIX 2.1 defines. A dict that matches the real spec
# byte-for-byte on the fields this project actually populates is more
# useful than a rich object model that's still incomplete.

from __future__ import annotations

import re
import uuid
from datetime import datetime, timezone
from typing import Any, Mapping

from .models import Indicator, IndicatorType

STIX_VERSION = "2.1"
BUNDLE_SPEC_VERSION = "2.1"

_HASH_ALGO_BY_LENGTH = {32: "MD5", 40: "SHA-1", 64: "SHA-256"}


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def new_stix_id(stix_type: str) -> str:
    return f"{stix_type}--{uuid.uuid4()}"


# --------------------------------------------------------------------------
# Building STIX objects out of this project's own types
# --------------------------------------------------------------------------


def _pattern_for_indicator(indicator: Indicator) -> str:
    if indicator.type is IndicatorType.IP:
        prop = "ipv6-addr:value" if ":" in indicator.value else "ipv4-addr:value"
        return f"[{prop} = '{indicator.value}']"
    if indicator.type is IndicatorType.DOMAIN:
        return f"[domain-name:value = '{indicator.value}']"
    if indicator.type is IndicatorType.URL:
        escaped = indicator.value.replace("\\", "\\\\").replace("'", "\\'")
        return f"[url:value = '{escaped}']"
    algo = _HASH_ALGO_BY_LENGTH.get(len(indicator.value), "SHA-256")
    return f"[file:hashes.'{algo}' = '{indicator.value}']"


_INDICATOR_TYPES_STIX = {
    IndicatorType.IP: "ipv4-addr",
    IndicatorType.DOMAIN: "domain-name",
    IndicatorType.URL: "url",
    IndicatorType.HASH: "file",
}


def to_stix_indicator(
    indicator: Indicator,
    *,
    confidence: int | None = None,
    labels: list[str] | None = None,
    description: str = "",
    valid_from: str | None = None,
) -> dict[str, Any]:
    """Builds a real STIX 2.1 Indicator SDO for one of this project's own
    `Indicator`s -- used when publishing/exporting this engine's findings
    in STIX form (e.g. to feed a TAXII collection or a MISP STIX import)."""
    obj: dict[str, Any] = {
        "type": "indicator",
        "spec_version": STIX_VERSION,
        "id": new_stix_id("indicator"),
        "created": _now_iso(),
        "modified": _now_iso(),
        "pattern": _pattern_for_indicator(indicator),
        "pattern_type": "stix",
        "valid_from": valid_from or _now_iso(),
        "indicator_types": labels or ["malicious-activity"],
        "description": description,
    }
    if confidence is not None:
        obj["confidence"] = max(0, min(100, confidence))
    return obj


def to_stix_bundle(objects: list[Mapping[str, Any]]) -> dict[str, Any]:
    return {"type": "bundle", "id": new_stix_id("bundle"), "objects": list(objects)}


# --------------------------------------------------------------------------
# Parsing STIX objects back into this project's own types
# --------------------------------------------------------------------------

# Matches the single-comparison shape: `[object-type:property = 'value']`
# or `[object-type:property = "value"]`, optionally with a trailing STIX
# qualifier this parser ignores (e.g. `REPEATS 1 TIMES`) -- deliberately
# not a general boolean-expression parser, see module docstring.
_SIMPLE_PATTERN_RE = re.compile(
    r"^\s*\[\s*([a-zA-Z0-9\-]+):([a-zA-Z0-9_.'\"\[\]-]+)\s*=\s*'((?:[^'\\]|\\.)*)'\s*\]",
)
_SIMPLE_PATTERN_RE_DQ = re.compile(
    r'^\s*\[\s*([a-zA-Z0-9\-]+):([a-zA-Z0-9_.\'"\[\]-]+)\s*=\s*"((?:[^"\\]|\\.)*)"\s*\]',
)
# A trailing STIX qualifier (REPEATS/WITHIN/START...STOP) is allowed after
# the single comparison; anything else left over -- most importantly a
# second observable-expression joined by AND/OR/FOLLOWEDBY -- means this
# pattern is outside the documented single-comparison subset.
_TRAILING_QUALIFIER_RE = re.compile(
    r"^\s*(REPEATS\s+\d+\s+TIMES|WITHIN\s+\d+(\.\d+)?\s+SECONDS|START\s+.+\s+STOP\s+.+)?\s*$",
    re.IGNORECASE,
)


def parse_stix_pattern(pattern: str) -> Indicator | None:
    """Recovers a single `Indicator` from a STIX Indicator SDO's
    `pattern` field, for the documented subset described in this
    module's docstring. Returns `None` (never raises) for anything
    outside that subset -- a STIX pattern this parser doesn't understand
    is a normal, expected gap for a real feed with a mix of simple IOCs
    and more elaborate multi-observable patterns, not a bug. Critically,
    this also rejects (rather than silently half-parses) a pattern that
    *starts* with a supported single comparison but then continues with
    `AND`/`OR`/`FOLLOWEDBY` into a second observable-expression this
    parser doesn't understand -- matching only the leading fragment and
    ignoring the rest would misrepresent a compound pattern as a simple
    one instead of honestly reporting it as unsupported."""
    match = _SIMPLE_PATTERN_RE.match(pattern) or _SIMPLE_PATTERN_RE_DQ.match(pattern)
    if not match:
        return None
    if not _TRAILING_QUALIFIER_RE.match(pattern[match.end():]):
        return None
    object_type, prop, value = match.groups()
    value = value.replace("\\'", "'").replace('\\"', '"')

    if object_type in ("ipv4-addr", "ipv6-addr") and prop == "value":
        return Indicator(IndicatorType.IP, value)
    if object_type == "domain-name" and prop == "value":
        return Indicator(IndicatorType.DOMAIN, value)
    if object_type == "url" and prop == "value":
        return Indicator(IndicatorType.URL, value)
    if object_type == "file" and prop.startswith("hashes."):
        return Indicator(IndicatorType.HASH, value.lower())
    return None


def parse_stix_bundle(bundle: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Returns the bundle's raw `objects` list -- callers (TAXII/MISP
    providers) dispatch on each object's own `type` field, since a real
    bundle mixes indicators, threat-actors, campaigns, attack-patterns,
    relationships, and identities together with no separation."""
    objects = bundle.get("objects")
    if not isinstance(objects, list):
        return []
    return [o for o in objects if isinstance(o, dict)]


def attack_pattern_technique_id(attack_pattern: Mapping[str, Any]) -> str | None:
    """A STIX Attack Pattern SDO carries its ATT&CK technique ID as an
    `external_reference` with `source_name: "mitre-attack"` -- the real,
    documented STIX<->ATT&CK linkage (see MITRE's own published ATT&CK
    STIX data), not a guess."""
    for ref in attack_pattern.get("external_references", []) or []:
        if isinstance(ref, dict) and ref.get("source_name") == "mitre-attack":
            external_id = ref.get("external_id")
            if isinstance(external_id, str):
                return external_id
    return None


def relationships_from_bundle(objects: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [o for o in objects if o.get("type") == "relationship"]


def objects_by_type(objects: list[dict[str, Any]], stix_type: str) -> list[dict[str, Any]]:
    return [o for o in objects if o.get("type") == stix_type]


def objects_by_id(objects: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    return {o["id"]: o for o in objects if isinstance(o.get("id"), str)}
