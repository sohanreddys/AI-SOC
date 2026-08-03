"""Core types for UEBA: the six entities this engine learns behavior for,
the feature/baseline/score shapes every downstream module shares, and the
five real detection categories (a sixth, impossible travel, is
deliberately absent -- see this module's own docstring on why).

Design decision — six entity types, two of which (HOST/DEVICE and
PROCESS/APPLICATION) key off the same raw identifier this project's event
schema actually carries, not a fabricated separate identity system:

- **HOST** vs **DEVICE**: this project's collectors have no asset-
  inventory concept (no hardware serial, no MDM device ID) -- both key
  off the same hostname string (`event.host`). What makes them genuinely
  different entities, not a duplicate, is the *behavioral surface* each
  baselines: HOST asks "what does this machine normally run" (process/
  file/network/command volume — the same framing `feature-store`'s own
  HOST features already use); DEVICE asks "how/when is this machine
  normally accessed" (login/logoff cadence, USB activity, off-hours
  access, how many distinct users touch it). A host can look perfectly
  normal on one axis while its DEVICE baseline flags a 3am login from an
  account that's never used it, or vice versa — two real, independent
  UEBA questions, honestly modeled as sharing a key rather than pretending
  a device-identity system exists that doesn't.
- **PROCESS** vs **APPLICATION**: PROCESS is keyed by the raw process
  image name (`bash`, `curl`, `sshd`) — "is this specific binary
  behaving normally, fleet-wide" (catches living-off-the-land abuse of a
  binary that's normally boring). APPLICATION is keyed by a coarser
  grouping derived from the executable path (the `.app` bundle name
  under `/Applications` when resolvable, else the process name itself)
  — "is this application's overall footprint normal" (catches an app
  whose *combination* of child processes/network/file activity has
  drifted, even if no single process name alone looks anomalous).

Design decision — five real detection categories, not six: the brief
names "Impossible travel (future)" explicitly as a forward-looking item.
This project's collectors never resolve a login's source to a geographic
location (no GeoIP database, no IP-to-geo service anywhere in this
codebase) — implementing it now would mean fabricating geolocation data
this engine doesn't have. `DetectionCategory` therefore has five real
members; `docs/UEBA_ARCHITECTURE.md` documents what impossible-travel
detection would need (a real GeoIP source and login events carrying a
resolvable source IP) as a concrete, honest follow-up rather than a
disabled stub sitting in the codebase pretending to be functional.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class EntityType(str, Enum):
    USER = "user"
    DEVICE = "device"
    PROCESS = "process"
    APPLICATION = "application"
    HOST = "host"
    NETWORK_DESTINATION = "network_destination"


class DetectionCategory(str, Enum):
    INSIDER_THREAT = "insider_threat"
    COMPROMISED_ACCOUNT = "compromised_account"
    CREDENTIAL_ABUSE = "credential_abuse"
    LATERAL_MOVEMENT = "lateral_movement"
    ABNORMAL_LOGIN = "abnormal_login"


def _now() -> float:
    return time.time()


@dataclass(frozen=True, slots=True)
class FeatureVector:
    entity_type: EntityType
    entity_id: str
    features: dict[str, float]
    event_id: str
    as_of: float = field(default_factory=_now)


@dataclass(slots=True)
class FeatureBaseline:
    """One feature's online baseline state for one entity -- see
    `baseline.py` for the exponentially-weighted update math this
    dataclass is a snapshot of. `n_observations` gates how much an
    analyst (or a z-score consumer) should trust a still-young baseline:
    the second observation for a brand-new entity produces a huge,
    meaningless z-score against a mean of exactly one prior point."""

    mean: float = 0.0
    variance: float = 0.0
    n_observations: int = 0
    last_updated: float = field(default_factory=_now)


@dataclass(frozen=True, slots=True)
class RiskFactor:
    name: str
    points: float
    description: str


@dataclass(frozen=True, slots=True)
class Finding:
    category: DetectionCategory
    entity_type: EntityType
    entity_id: str
    title: str
    description: str
    severity_points: float  # this finding's own contribution, before the composite formula's caps
    evidence: dict[str, Any]
    detected_at: float = field(default_factory=_now)


@dataclass(frozen=True, slots=True)
class EntityScore:
    entity_type: EntityType
    entity_id: str
    total_score: float  # 0-100
    factors: tuple[RiskFactor, ...]
    findings: tuple[Finding, ...]
    isolation_forest_score: float | None  # 0-100, None if that entity type's model isn't trained yet
    z_scores: dict[str, float]  # per-feature, for the "baseline vs actual" visualization
    scored_at: float = field(default_factory=_now)
