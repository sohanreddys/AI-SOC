"""launch_daemon — root-scope persistence artifacts (/Library/LaunchDaemons,
/System/Library/LaunchDaemons). See _plist_persistence_base.py for the
shared watch/parse logic and ../correlation/persistence_detector.py for
how a write here gets linked to the process it later launches (MITRE
T1543.001 — Create or Modify System Process: Launch Agent).

Design decision — `requires_privilege = True`: unlike ~/Library/
LaunchAgents (user-writable), /Library/LaunchDaemons requires root to
reliably read/watch, and daemons themselves always run as root
regardless of who's watching -- a compromise landing here is structurally
more severe than a LaunchAgent, which is exactly why this is tracked as
a distinct plugin (and distinct MITRE technique) rather than folded into
launch_agent.py's scope. See PluginManager's manifest.requires_privilege
field, which main.py uses to decide whether this plugin can run at all
given the process's actual privilege level.
"""

from __future__ import annotations

from ..models import EventType
from ..plugin_base import PluginManifest
from ._plist_persistence_base import PlistPersistenceWatchPlugin

_MANIFEST = PluginManifest(
    name="launch_daemon",
    source="launch_daemon",
    supported_platforms=frozenset({"darwin"}),
    requires_privilege=True,
    requires_esf=False,
    description="LaunchDaemon plist creation/modification/removal (root scope).",
)


class LaunchDaemonPlugin(PlistPersistenceWatchPlugin):
    manifest = _MANIFEST
    default_paths = ["/Library/LaunchDaemons", "/System/Library/LaunchDaemons"]
    write_event_type = EventType.LAUNCH_DAEMON_WRITE
    remove_event_type = EventType.LAUNCH_DAEMON_REMOVE
