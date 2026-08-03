"""Aggregates every behavior detector into one flat list for BehaviorEngine.

Same pattern as `rules/__init__.py` — one instantiated detector per module,
concatenated here. Each detector holds its own sliding-window state, so
instances (not classes) go in this list.
"""

from __future__ import annotations

from ..behavior_engine import BehaviorDetector
from .credential_attack import CredentialAttackDetector
from .data_exfiltration import DataExfiltrationDetector
from .dns_tunneling import DnsTunnelingVolumeDetector
from .lateral_movement import LateralMovementDetector
from .malware_dropper_beacon import MalwareDropperBeaconDetector
from .port_scan import PortScanDetector

ALL_BEHAVIORS: list[BehaviorDetector] = [
    PortScanDetector(),
    CredentialAttackDetector(),
    DataExfiltrationDetector(),
    DnsTunnelingVolumeDetector(),
    LateralMovementDetector(),
    MalwareDropperBeaconDetector(),
]

__all__ = ["ALL_BEHAVIORS"]
