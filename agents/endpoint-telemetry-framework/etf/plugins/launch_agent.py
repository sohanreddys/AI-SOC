"""launch_agent — user-scope persistence artifacts (~/Library/LaunchAgents,
/Library/LaunchAgents). See _plist_persistence_base.py for the shared
watch/parse logic and ../correlation/persistence_detector.py for how a
write here gets linked to the process it later launches (MITRE
T1547.011 — Boot or Logon Autostart Execution: Plist Modification).
"""

from __future__ import annotations

from ..models import EventType
from ..plugin_base import PluginManifest
from ._plist_persistence_base import PlistPersistenceWatchPlugin

_MANIFEST = PluginManifest(
    name="launch_agent",
    source="launch_agent",
    supported_platforms=frozenset({"darwin"}),
    requires_privilege=False,  # ~/Library/LaunchAgents is user-writable; /Library/LaunchAgents needs root to read reliably
    requires_esf=False,
    description="LaunchAgent plist creation/modification/removal (user + system scope).",
)


class LaunchAgentPlugin(PlistPersistenceWatchPlugin):
    manifest = _MANIFEST
    default_paths = ["~/Library/LaunchAgents", "/Library/LaunchAgents"]
    write_event_type = EventType.LAUNCH_AGENT_WRITE
    remove_event_type = EventType.LAUNCH_AGENT_REMOVE
