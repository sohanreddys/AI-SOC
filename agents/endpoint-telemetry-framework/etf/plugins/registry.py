"""The one place the plugin manager discovers what plugins exist.

Design decision — a flat list plus a platform filter, not a
per-platform dict the caller has to pick from manually: every plugin
already declares its own `supported_platforms` in its manifest (see
plugin_base.py), so this module's only job is to know the full set and
defer to that declaration — adding a plugin means adding one import and
one line to `ALL_PLUGINS` here, never touching `plugin_manager.py` or
`main.py` (see FOLDER_STRUCTURE.md's "registry.py is the single wiring
point" convention).
"""

from __future__ import annotations

from ..plugin_base import CollectorPlugin, current_platform
from .app_launch import AppLaunchPlugin
from .auth_log_plugin import AuthLogPlugin
from .file_activity import FileActivityPlugin
from .launch_agent import LaunchAgentPlugin
from .launch_daemon import LaunchDaemonPlugin
from .login_session import LoginSessionPlugin
from .network_conn import NetworkConnPlugin
from .process_exec import ProcessExecPlugin
from .scheduled_task import ScheduledTaskPlugin
from .unified_log_plugin import UnifiedLogPlugin
from .usb_device import UsbDevicePlugin
from .wazuh_bridge import WazuhBridgePlugin

ALL_PLUGINS: list[type[CollectorPlugin]] = [
    ProcessExecPlugin,
    FileActivityPlugin,
    NetworkConnPlugin,
    UnifiedLogPlugin,
    AuthLogPlugin,
    LoginSessionPlugin,
    AppLaunchPlugin,
    LaunchAgentPlugin,
    LaunchDaemonPlugin,
    ScheduledTaskPlugin,
    UsbDevicePlugin,
    WazuhBridgePlugin,
]


def resolve_plugins(platform: str | None = None) -> list[type[CollectorPlugin]]:
    """Every registered plugin whose manifest claims support for
    `platform` (defaults to the host's own `sys.platform`) -- the
    platform-aware filtering `ARCHITECTURE.md` promises for the future
    Windows/Linux backends: adding a plugin whose manifest declares
    `frozenset({"win32"})` makes it show up here automatically on a
    Windows host without any change to this function.
    """
    target = platform or current_platform()
    return [cls for cls in ALL_PLUGINS if target in cls.manifest.supported_platforms]
