# The one channel with no external destination — a macOS Notification
# Center popup via `osascript`, entirely local to the machine running the
# engine. That's what makes it safe to use as the always-on default channel
# for non-escalated alerts (see config.py's default_channels) even with no
# credentials configured anywhere: there's no recipient to misconfigure.

from __future__ import annotations

import asyncio
import shutil

from ..models import DeliveryResult
from .base import NotificationChannel, format_message


class DesktopChannel(NotificationChannel):
    name = "desktop"

    @property
    def configured(self) -> bool:
        return shutil.which("osascript") is not None

    async def send(self, item) -> DeliveryResult:
        if not self.configured:
            return DeliveryResult(self.name, False, "osascript not available (non-macOS host)")
        title, body = format_message(item)
        script = (
            f"display notification {_applescript_string(body[:200])} "
            f"with title {_applescript_string('AI-SOC Alert')} "
            f"subtitle {_applescript_string(title[:100])}"
        )
        proc = await asyncio.create_subprocess_exec(
            "osascript",
            "-e",
            script,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        _, stderr = await proc.communicate()
        if proc.returncode == 0:
            return DeliveryResult(self.name, True, "notification displayed")
        return DeliveryResult(self.name, False, stderr.decode().strip() or "osascript failed")


def _applescript_string(text: str) -> str:
    escaped = text.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'
