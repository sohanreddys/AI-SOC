"""Importing this package registers every feature definition -- each
extractor module calls `registry.register()` at import time (module-
level side effect), the same pattern `endpoint-telemetry-framework/etf/
plugins/registry.py` and every parser registry in this project already
uses. `load_all()` is the one call site anything that needs the full
registry populated (the pipeline, the CLI, tests) makes; it's
idempotent because Python only executes a module's top level once per
process regardless of how many times it's imported.
"""

from __future__ import annotations

from . import (
    auth_frequency,
    command_execution,
    dns_statistics,
    file_activity,
    host_activity,
    network_behavior,
    privilege_escalation,
    process_chains,
    process_frequency,
    threat_intel,
    usb_activity,
    user_activity,
)

_MODULES = (
    auth_frequency,
    command_execution,
    dns_statistics,
    file_activity,
    host_activity,
    network_behavior,
    privilege_escalation,
    process_chains,
    process_frequency,
    threat_intel,
    usb_activity,
    user_activity,
)


def load_all() -> None:
    """No-op function body -- importing this package already ran every
    extractor module's registration side effect. Exists so call sites
    can write `extractors.load_all()` and have an explicit, greppable
    statement of intent instead of relying on an implicit import having
    already happened somewhere else."""
